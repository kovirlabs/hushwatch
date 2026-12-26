//! Devices held against their kind: what is reported, how it is put together, and above
//! all what is not reported. All data is made up, with addresses for documentation.

use hushwatch_engine::profiles::{Book, Line, Settings, Site, Tool};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::time::{Duration, Instant};
use tw_device::{Guests, Order, Request};
use tw_event::Mac;
use tw_ingest::{Format, read_line};
use tw_rules::{Confidence, Config, Detection, Rules};

const SECOND: i64 = 1_000_000;
const HOUR: i64 = 3600 * SECOND;
const DAY: i64 = 24 * HOUR;
/// 2026-12-01T08:00:00Z
const START: i64 = 1_796_112_000 * SECOND;
const CAMERA: u8 = 5;
const NAS: u8 = 6;
const OUT: &str = "203.0.113.80";

fn mac(n: u8) -> Mac {
    Mac([0, 0, 0x5e, 0, 0x53, n])
}

fn ip(n: u8) -> String {
    format!("192.0.2.{n}")
}

struct Sim {
    dir: tempfile::TempDir,
    set: Settings,
    site: Site,
    devices_set: tw_device::Settings,
    devices: tw_device::Book,
    book: Option<Book>,
    rules: Rules,
    /// What another part made of the last events.
    others: Vec<Detection>,
    wall: i64,
    line: u64,
    orders: u32,
    start: Instant,
    /// By rule, entity and time, as the engine makes ids.
    index: BTreeMap<(String, String, i64), Detection>,
    /// Times that something was written to the index.
    writes: usize,
}

impl Sim {
    fn new() -> Sim {
        Sim::with(Settings::default(), tw_device::Settings::default(), |_| ())
    }

    fn with(set: Settings, devices_set: tw_device::Settings, change: impl Fn(&mut Site)) -> Sim {
        let inside = vec!["192.0.2.0/24".parse().unwrap()];
        let mut site = Site {
            internal: inside.clone(),
            guests: Guests::new(&devices_set, &inside),
            ..Site::default()
        };
        change(&mut site);
        // In memory where that is possible: many files are forced to disk here.
        let dir = tempfile::tempdir_in("/dev/shm").or_else(|_| tempfile::tempdir());
        let (dir, start) = (dir.unwrap(), Instant::now());
        let devices = tw_device::Book::open(dir.path(), devices_set.clone(), inside, start);
        let mut s = Sim {
            set,
            site,
            devices_set,
            devices: devices.unwrap(),
            book: None,
            rules: Rules::new(Config::parse("internal = ['192.0.2.0/24']").unwrap()),
            others: vec![],
            wall: START,
            line: 0,
            orders: 0,
            start,
            index: BTreeMap::new(),
            writes: 0,
            dir,
        };
        s.open();
        s.lease(CAMERA);
        s.lease(NAS);
        s.kind(CAMERA, Some("camera"));
        s
    }

    fn now(&self) -> Instant {
        self.start + Duration::from_micros((self.wall - START) as u64)
    }

    fn open(&mut self) {
        let site = self.site.clone();
        let b = Book::open(self.dir.path(), self.set.clone(), site, self.now());
        self.book = Some(b.unwrap());
    }

    /// Without saving anything first.
    fn crash(&mut self) {
        self.book = None;
        self.open();
    }

    fn b(&self) -> &Book {
        self.book.as_ref().unwrap()
    }

    fn event(&mut self, f: Format, v: &Value) {
        self.line += 1;
        self.again(self.line, f, v);
    }

    fn again(&mut self, line: u64, f: Format, v: &Value) {
        let e = read_line(f, &v.to_string()).unwrap();
        let now = self.now();
        self.devices.see(("log", line), &e, self.wall, now);
        let found = self.rules.see(&e, self.wall);
        let l = Line {
            input: "log",
            number: line,
            event: &e,
            found: &found,
        };
        self.b().see(l, &self.devices, self.wall, now);
        self.others.extend(found);
    }

    fn order(&mut self, order: Order) {
        self.orders += 1;
        let (id, by) = (self.orders.to_string(), "owner".into());
        self.devices.ask(Request { id, by, order });
        let now = self.now();
        self.devices.work(now, self.wall, now, true);
        let (done, _) = self.devices.done();
        assert!(done.iter().all(|d| d.done), "{done:?}");
        self.devices.told(&done);
    }

    fn kind(&mut self, n: u8, kind: Option<&str>) {
        let kind = kind.map(Into::into);
        self.order(Order::Kind { mac: mac(n), kind });
    }

    fn name(&mut self, n: u8, name: &str) {
        let name = Some(name.into());
        self.order(Order::Confirm { mac: mac(n), name });
    }

    fn lease(&mut self, n: u8) {
        let v = json!({"ts": self.wall as f64 / 1e6, "uids": ["C"], "mac": mac(n).to_string(),
            "assigned_addr": ip(n), "lease_time": 864_000.0, "msg_types": ["REQUEST", "ACK"]});
        self.event(Format::ZeekDhcp, &v);
    }

    fn conn(&self, a: u8, b: &str, port: u16, history: &str) -> Value {
        let mut v = json!({"ts": self.wall as f64 / 1e6, "uid": "C1", "id.orig_h": ip(a), "id.orig_p": 50_000,
            "id.resp_h": b, "id.resp_p": port, "proto": "tcp", "duration": 0.5, "history": history,
            "orig_ip_bytes": 900, "resp_ip_bytes": 4000, "orig_l2_addr": mac(a).to_string()});
        v["resp_l2_addr"] = match b.strip_prefix("192.0.2.") {
            Some(n) => mac(n.parse().unwrap()).to_string().into(),
            None => mac(1).to_string().into(),
        };
        v
    }

    fn calls(&mut self, a: u8, b: &str, port: u16) {
        let v = self.conn(a, b, port, "ShADadFf");
        self.event(Format::ZeekConn, &v);
    }

    /// A round of the thread that delivers. The index takes everything.
    fn tell(&mut self) {
        let now = self.now();
        self.b().work(&self.devices, self.wall, now, false);
        let h = self.b().reports(self.wall);
        for d in &h.reports {
            let k = (d.rule.to_string(), d.entity.clone(), d.ts_micros);
            if let Some(old) = self.index.insert(k, d.clone()) {
                assert!(d.observed >= old.observed, "it got weaker");
            }
            self.writes += 1;
        }
        self.b().stored(h, now);
    }

    fn of(&self, rule: &str) -> Vec<&Detection> {
        self.index.values().filter(|d| d.rule == rule).collect()
    }

    /// The only notice.
    fn one(&mut self) -> Detection {
        self.tell();
        let all = self.of("profile_notice");
        assert_eq!(all.len(), 1, "{all:?}");
        all[0].clone()
    }

    fn none(&mut self, why: &str) {
        self.tell();
        assert!(self.index.is_empty(), "{why}: {:?}", self.index);
    }

    /// No notice; that a device is not checked may be said.
    fn no_notice(&mut self, why: &str) {
        self.tell();
        assert!(
            self.of("profile_notice").is_empty(),
            "{why}: {:?}",
            self.index
        );
    }

    /// The only report that a device is not checked.
    fn unchecked(&mut self) -> Detection {
        self.tell();
        let all = self.of("profile_unchecked");
        assert_eq!(all.len(), 1, "{all:?}");
        all[0].clone()
    }

    fn status(&self) -> Value {
        self.b().status()
    }

    fn own(&mut self, text: &str) {
        let p = self.dir.path().join("own.toml");
        std::fs::write(&p, format!("schema = 1\nlayer = \"owner\"\n{text}")).unwrap();
        self.set.file = Some(p);
        self.crash();
    }
}

#[test]
fn a_camera_that_calls_telnet_is_reported_in_full() {
    let mut s = Sim::new();
    s.name(CAMERA, "Yard");
    s.calls(CAMERA, &ip(9), 23);
    let d = s.one();
    assert_eq!(d.entity, "mac:00:00:5e:00:53:05");
    assert_eq!(d.confidence, Confidence::Medium);
    for says in [
        "\"Yard\" (00:00:5e:00:53:05)",
        "\"Camera\"",
        "192.0.2.9 (inside), tcp port 23",
        "data came back",
        "camera-no-telnet",
        "Sending pictures takes no Telnet",
        "Source of the rule: what such a device is for",
        "Nothing was done",
    ] {
        assert!(d.summary.contains(says), "{says}: {}", d.summary);
    }
    assert_eq!(d.values, ["192.0.2.9 tcp port 23"]);
    assert_eq!(d.evidence[0]["id"], "C1");
    assert_eq!(d.ts_micros, START);
    let v = s.status();
    assert_eq!(v["events"]["notices_full"], 1, "{v}");
    assert_eq!(v["devices_with_a_kind"], 1);
    // Numbers only: the status is in the index.
    let t = v.to_string();
    assert!(!t.contains("192.0.2.") && !t.contains("00:00:5e") && !t.contains("Yard"));
}

/// Generated, and must not fire: what a camera does all day, and what others do.
#[test]
fn generated_ordinary_traffic_gives_nothing() {
    let mut s = Sim::new();
    for _ in 0..200 {
        s.wall += 60 * SECOND;
        s.calls(CAMERA, &ip(NAS), 445);
        s.calls(CAMERA, OUT, 443);
        s.calls(NAS, &ip(CAMERA), 554);
        // A device without a kind may do as it likes.
        s.calls(NAS, &ip(9), 23);
        s.calls(9, &ip(NAS), 23);
        s.tell();
    }
    s.none("ordinary");
    let v = s.status();
    assert_eq!(v["events"]["noticed"], 0, "{v}");
    assert!(v["events"]["looked_at"].as_u64() >= Some(600), "{v}");
}

#[test]
fn what_can_be_forged_is_said_to_be() {
    let mut s = Sim::new();
    let v = s.conn(CAMERA, &ip(9), 23, "S");
    s.event(Format::ZeekConn, &v);
    let d = s.one();
    assert_eq!(d.confidence, Confidence::Low);
    assert!(
        d.summary.contains("somebody else can forge this"),
        "{}",
        d.summary
    );
    // More behind it: told at once, as the same report.
    s.calls(CAMERA, &ip(9), 23);
    let d = s.one();
    assert_eq!((d.confidence, d.observed), (Confidence::Medium, 2));
    assert!(d.summary.contains("data came back"), "{}", d.summary);

    // Also if there are not twice as many.
    let mut s = Sim::new();
    for _ in 0..4 {
        s.event(Format::ZeekConn, &v);
    }
    assert_eq!(s.one().observed, 4);
    s.calls(CAMERA, &ip(9), 23);
    let d = s.one();
    assert_eq!((d.confidence, d.observed), (Confidence::Medium, 5));
}

#[test]
fn somebody_outside_who_reaches_a_camera() {
    let mut s = Sim::new();
    let mut v = s.conn(CAMERA, OUT, 80, "ShADadFf");
    let o = v.as_object_mut().unwrap();
    for (a, b) in [("id.orig_h", "id.resp_h"), ("orig_l2_addr", "resp_l2_addr")] {
        let (x, y) = (o[a].clone(), o[b].clone());
        (o[a], o[b]) = (y, x);
    }
    s.event(Format::ZeekConn, &v);
    let d = s.one();
    assert!(
        d.summary
            .contains("203.0.113.80 (outside) began a connection to it")
    );
    assert!(
        d.summary.contains("camera-not-from-outside"),
        "{}",
        d.summary
    );
    assert_eq!(d.confidence, Confidence::Low);
}

#[test]
fn a_flood_is_one_report_that_counts() {
    let mut s = Sim::new();
    for n in 0..5000 {
        s.wall += SECOND;
        s.calls(CAMERA, &ip(9 + (n % 30) as u8), 23);
        if n % 10 == 0 {
            s.tell();
        }
    }
    let d = s.one();
    // Told when there were twice as many, so seldom.
    assert!(s.writes < 20, "{}", s.writes);
    assert!((2500..=5000).contains(&d.observed), "{}", d.observed);
    assert_eq!(d.values.len(), 11);
    assert_eq!(d.values[10], "and others");
    assert_eq!(d.evidence.len(), 3);
    // Once the day is over, all of them.
    s.wall += DAY;
    assert_eq!(s.one().observed, 5000);
    let writes = s.writes;
    for _ in 0..50 {
        s.wall += HOUR;
        s.tell();
    }
    assert_eq!(s.writes, writes);
    // The next day has its own.
    s.calls(CAMERA, &ip(9), 23);
    s.tell();
    assert_eq!(s.of("profile_notice").len(), 2);
}

#[test]
fn beyond_the_limits_it_is_counted_and_that_is_told() {
    let set = Settings {
        reports_per_day: 3,
        reports_per_device: 2,
        ..Settings::default()
    };
    let mut s = Sim::with(set, tw_device::Settings::default(), |_| ());
    // Three rules by one device, and two devices more.
    for port in [23, 3389, 23, 3389] {
        s.calls(CAMERA, &ip(9), port);
    }
    let own = |s: &mut Sim, n: u8| {
        s.lease(n);
        s.kind(n, Some("camera"));
        s.calls(n, &ip(9), 23);
    };
    own(&mut s, 20);
    own(&mut s, 21);
    own(&mut s, 22);
    s.tell();
    assert_eq!(s.of("profile_notice").len(), 3);
    let more = s.of("profile_notices");
    assert_eq!((more.len(), more[0].observed), (1, 2));
    let v = &s.status()["days"]["2026-12-01"];
    assert_eq!(
        (&v["reports"], &v["did_not_fit"], &v["more"]),
        (&json!(3), &json!(7), &json!(2))
    );
}

#[test]
fn one_device_does_not_use_up_the_room_of_others() {
    let set = Settings {
        reports_per_device: 1,
        ..Settings::default()
    };
    let mut s = Sim::with(set, tw_device::Settings::default(), |_| ());
    s.lease(20);
    s.kind(20, Some("camera"));
    for n in [CAMERA, 20] {
        s.calls(n, &ip(9), 23);
        s.calls(n, &ip(9), 3389);
    }
    s.tell();
    assert_eq!(s.of("profile_notice").len(), 2);
    assert_eq!(s.of("profile_notices")[0].observed, 2);
}

#[test]
fn forged_packets_take_no_room_from_what_is_sure() {
    let set = Settings {
        reports_per_day: 1,
        reports_per_device: 1,
        ..Settings::default()
    };
    let mut s = Sim::with(set, tw_device::Settings::default(), |_| ());
    for port in [3389, 23] {
        let v = s.conn(CAMERA, &ip(9), port, "S");
        s.event(Format::ZeekConn, &v);
    }
    s.calls(CAMERA, &ip(9), 23);
    s.tell();
    let sure = |d: &&&Detection| d.confidence == Confidence::Medium;
    let all = s.of("profile_notice");
    assert_eq!((all.len(), all.iter().filter(sure).count()), (2, 1));
    assert_eq!(s.of("profile_notices")[0].observed, 1);
}

#[test]
fn two_rules_broken_at_the_same_moment_are_two_reports() {
    let mut s = Sim::new();
    // The same time in both events.
    s.calls(CAMERA, &ip(9), 23);
    s.calls(CAMERA, &ip(9), 3389);
    s.tell();
    let all = s.of("profile_notice");
    assert_eq!(all.len(), 2);
    assert_ne!(all[0].ts_micros, all[1].ts_micros);
}

#[test]
fn a_restart_loses_and_repeats_nothing() {
    let mut s = Sim::new();
    s.calls(CAMERA, &ip(9), 23);
    let (line, v) = (s.line, s.conn(CAMERA, &ip(9), 23, "ShADadFf"));
    // It was handed out, and the engine is killed before the index has it.
    let first = s.b().reports(s.wall).reports;
    assert_eq!(first.len(), 1);
    s.crash();
    assert_eq!(s.b().last_line("log"), line);
    s.again(line, Format::ZeekConn, &v);
    let d = s.one();
    assert_eq!((d.observed, d.ts_micros), (1, first[0].ts_micros));
    assert_eq!(s.status()["seen_before"], 1);
    // It is saved when the engine ends, and then nothing is told again.
    let now = s.now();
    s.b().work(&s.devices, s.wall, now, true);
    s.crash();
    let writes = s.writes;
    s.tell();
    assert_eq!(s.writes, writes);
    // What was found and not saved is found again.
    s.wall += SECOND;
    s.calls(CAMERA, &ip(9), 23);
    assert!(!s.b().saved_up_to(s.now()));
    let v = s.conn(CAMERA, &ip(9), 23, "ShADadFf");
    s.crash();
    s.again(s.line, Format::ZeekConn, &v);
    assert_eq!(s.one().observed, 2);
}

#[test]
fn a_file_that_cannot_be_written_hands_nothing_out() {
    let mut s = Sim::new();
    s.calls(CAMERA, &ip(9), 23);
    let new = s.dir.path().join("profiles.new");
    std::fs::create_dir(&new).unwrap();
    s.none("it is not in the file");
    assert!(s.status()["save_errors"].as_u64() > Some(0));
    std::fs::remove_dir(&new).unwrap();
    s.one();
}

#[test]
fn guests_are_left_out_at_either_end() {
    let set = tw_device::Settings {
        guest_networks: vec!["192.0.2.128/25".parse().unwrap()],
        ..tw_device::Settings::default()
    };
    let mut s = Sim::with(Settings::default(), set, |_| ());
    s.calls(CAMERA, &ip(200), 23);
    s.calls(200, &ip(CAMERA), 23);
    s.none("a guest");
    assert_eq!(s.status()["left_out"]["guests"], 2);
    let file = std::fs::read_to_string(s.dir.path().join("profiles.json")).unwrap_or_default();
    assert!(!file.contains("192.0.2.200"));
    // Somebody outside is no guest.
    s.calls(CAMERA, OUT, 23);
    s.one();
}

#[test]
fn guests_that_are_named_later_are_forgotten() {
    let mut s = Sim::new();
    s.calls(CAMERA, &ip(200), 23);
    s.one();
    let set = tw_device::Settings {
        guest_networks: vec!["192.0.2.128/25".parse().unwrap()],
        ..tw_device::Settings::default()
    };
    s.site.guests = Guests::new(&set, &s.site.internal);
    s.crash();
    s.tell();
    let file = std::fs::read_to_string(s.dir.path().join("profiles.json")).unwrap();
    assert!(!file.contains("192.0.2.200"), "{file}");
}

#[test]
fn an_address_that_is_not_surely_its_own_says_nothing() {
    let mut s = Sim::new();
    // Only seen: a device with a fixed address that no server gave it.
    s.calls(30, &ip(9), 80);
    s.kind(30, Some("camera"));
    s.calls(30, &ip(9), 23);
    s.no_notice("only seen");
    assert_eq!(s.status()["left_out"]["address_only_seen"], 1);
    // Two use it.
    let mut v = s.conn(CAMERA, &ip(9), 80, "ShADadFf");
    v["orig_l2_addr"] = mac(31).to_string().into();
    s.event(Format::ZeekConn, &v);
    s.calls(CAMERA, &ip(9), 23);
    s.no_notice("disputed");
    assert!(s.status()["left_out"]["address_disputed"].as_u64() > Some(0));
}

#[test]
fn what_passes_on_traffic_and_routers_are_left_out() {
    let mut s = Sim::new();
    // Behind the camera's hardware address there are other senders.
    let mut v = s.conn(CAMERA, &ip(9), 80, "ShADadFf");
    v["id.orig_h"] = "198.51.100.7".into();
    s.event(Format::ZeekConn, &v);
    s.calls(CAMERA, &ip(9), 23);
    s.no_notice("passes on");
    assert_eq!(s.status()["left_out"]["passes_on_traffic"], 1);

    let set = tw_device::Settings {
        routers: vec![mac(CAMERA)],
        ..tw_device::Settings::default()
    };
    let mut s = Sim::with(Settings::default(), set, |_| ());
    s.calls(CAMERA, &ip(9), 23);
    s.no_notice("a router");
}

#[test]
fn a_source_that_no_rule_looks_at_is_left_out() {
    let ignore = |s: &mut Site| s.ignore = vec!["192.0.2.5/32".parse().unwrap()];
    let mut s = Sim::with(Settings::default(), tw_device::Settings::default(), ignore);
    s.calls(CAMERA, &ip(9), 23);
    s.no_notice("ignored");
    assert_eq!(s.status()["left_out"]["ignored_sources"], 1);
}

#[test]
fn only_one_tool_is_read() {
    let flow = |s: &Sim| {
        let t = jiff::Timestamp::from_microsecond(s.wall).unwrap();
        json!({"timestamp": t.strftime("%Y-%m-%dT%H:%M:%S%.6f+0000").to_string(), "event_type": "flow", "flow_id": 7,
            "src_ip": ip(CAMERA), "src_port": 50_000, "dest_ip": ip(9), "dest_port": 23, "proto": "TCP",
            "flow": {"bytes_toserver": 900, "bytes_toclient": 4000, "pkts_toserver": 5, "pkts_toclient": 5},
            "tcp": {"tcp_flags_ts": "1b", "tcp_flags_tc": "1b"}})
    };
    let mut s = Sim::new();
    let v = flow(&s);
    s.event(Format::SuricataEve, &v);
    s.none("Suricata is not the one");
    s.set.tool = Tool::Suricata;
    s.crash();
    s.calls(CAMERA, &ip(9), 23);
    s.none("Zeek is not the one");
    // Without a hardware address it is less sure whose it is.
    s.event(Format::SuricataEve, &v);
    assert_eq!(s.one().confidence, Confidence::Low);
    let mut v = v;
    v["ether"] = json!({"src_macs": [mac(CAMERA).to_string()], "dest_macs": [mac(9).to_string()]});
    s.event(Format::SuricataEve, &v);
    assert_eq!(s.one().confidence, Confidence::Medium);
}

#[test]
fn a_search_of_the_network_is_held_against_it_and_stays_what_it_is() {
    let mut s = Sim::new();
    for n in 0..45 {
        s.wall += SECOND / 2;
        let v = s.conn(CAMERA, &ip(100 + n), 8080, "S");
        s.event(Format::ZeekConn, &v);
    }
    let d = s.one();
    assert!(
        d.summary.contains("camera-no-search-of-the-network"),
        "{}",
        d.summary
    );
    assert!(
        d.summary.contains("reported as host_sweep with 40 hosts"),
        "{}",
        d.summary
    );
    assert_eq!(d.confidence, Confidence::Low);
    // The other report is the same as without profiles.
    let sweeps: Vec<_> = s.others.iter().map(|d| (d.rule, d.confidence)).collect();
    assert_eq!(sweeps, [("host_sweep", Confidence::Medium)]);
}

#[test]
fn a_search_that_may_be_answers_is_not() {
    let mut s = Sim::new();
    for n in 0..200u16 {
        let mut v = s.conn(CAMERA, &ip(30 + (n % 200) as u8), 50_000 + n, "D");
        (v["id.orig_p"], v["proto"]) = (53.into(), "udp".into());
        s.event(Format::ZeekConn, &v);
    }
    s.wall += 300 * SECOND;
    s.calls(NAS, &ip(9), 80);
    assert_eq!(s.others.len(), 1, "{:?}", s.others);
    s.none("answers");
    assert_eq!(s.status()["left_out"]["sweeps_of_answers"], 1);
}

#[test]
fn the_owners_file_allows_forbids_and_leaves_out() {
    let mut s = Sim::new();
    s.name(CAMERA, "Yard");
    s.own("[[off]]\nrule = \"camera-no-telnet\"\nreason = \"an old one\"\nfor = { device = \"yard\" }\n\
        [[rule]]\nname = \"own-no-ssh\"\nsays = \"never\"\nstatus = \"provisional\"\nsource = { from = \"owner\" }\nreason = \"It has no use for it.\"\nfor = { device = \"Yard\" }\n\
        when = { side = \"began\", with = \"anywhere\", proto = \"tcp\", ports = [22] }\n");
    assert_eq!(s.status()["state"], "on");
    s.calls(CAMERA, &ip(9), 23);
    s.none("allowed");
    s.calls(CAMERA, &ip(9), 22);
    let d = s.one();
    assert!(
        d.summary.contains("own-no-ssh: It has no use for it."),
        "{}",
        d.summary
    );
    assert!(d.summary.contains("Source of the rule: your own file"));
    assert_eq!(s.status()["rules_for_nobody"], 0);
    // With another name, neither holds any more, and that is told.
    s.name(CAMERA, "Garden");
    s.wall += 120 * SECOND;
    s.tell();
    assert_eq!(s.status()["rules_for_nobody"], 2);
    s.calls(CAMERA, &ip(9), 23);
    s.tell();
    assert_eq!(s.of("profile_notice").len(), 2);

    // A whole source can be left out.
    let mut s = Sim::new();
    s.set.leave_out = vec![tw_profile::Origin::Job];
    s.crash();
    s.calls(CAMERA, &ip(9), 23);
    s.none("left out");
}

#[test]
fn a_mistake_in_the_owners_file_stops_it_and_is_told_each_day() {
    let mut s = Sim::new();
    s.own(
        "[[off]]\nrule = \"camera-no-telnett\"\nreason = \"an old one\"\n[[rule]]\nname = \"x\"\n",
    );
    let v = s.status();
    assert_eq!((&v["state"], s.b().state()), (&json!("failed"), "failed"));
    assert!(v["problems_in_your_file"].as_u64() > Some(0), "{v}");
    for _ in 0..3 {
        s.calls(CAMERA, &ip(9), 23);
        s.tell();
    }
    // Not even the shipped ones: what he allows is not known.
    assert!(s.of("profile_notice").is_empty());
    let t = s.of("profile_file");
    assert_eq!((t.len(), s.writes), (1, 1));
    assert!(t[0].summary.contains("your own file"), "{}", t[0].summary);
    assert!(!t[0].values.is_empty());
    assert_eq!(s.status()["not_checked"], 3);
    // Not again on the same day after a restart, and again on the next one.
    let now = s.now();
    s.b().work(&s.devices, s.wall, now, true);
    s.crash();
    s.tell();
    assert_eq!(s.writes, 1);
    s.wall += DAY;
    s.tell();
    assert_eq!(s.of("profile_file").len(), 2);
    // A file that is not there is no empty one.
    s.set.file = Some(s.dir.path().join("none.toml"));
    s.crash();
    assert_eq!(s.b().state(), "failed");
}

#[test]
fn another_kind_and_none_take_effect_at_once() {
    let mut s = Sim::new();
    s.kind(CAMERA, None);
    s.calls(CAMERA, &ip(9), 23);
    s.none("no kind");
    s.kind(CAMERA, Some("camera"));
    s.calls(CAMERA, &ip(9), 23);
    s.one();
    // A hypervisor may do that inside.
    s.kind(CAMERA, Some("hypervisor"));
    s.calls(CAMERA, &ip(9), 23);
    assert_eq!(s.status()["events"]["noticed"], 1);
}

#[test]
fn a_deleted_device_leaves_nothing_behind() {
    let mut s = Sim::new();
    s.name(CAMERA, "Yard");
    s.calls(CAMERA, &ip(9), 23);
    s.one();
    let file = s.dir.path().join("profiles.json");
    let text = || std::fs::read_to_string(&file).unwrap();
    assert!(text().contains("Yard"));
    s.order(Order::Delete { mac: mac(CAMERA) });
    s.tell();
    assert!(
        !text().contains("Yard") && !text().contains("00:00:5e:00:53:05"),
        "{}",
        text()
    );
    assert!(s.devices_set.guest_networks.is_empty());
}

#[test]
fn a_damaged_file_is_put_aside() {
    let mut s = Sim::new();
    s.calls(CAMERA, &ip(9), 23);
    s.one();
    std::fs::write(s.dir.path().join("profiles.json"), "{\"found\": [").unwrap();
    s.crash();
    assert!(s.dir.path().join("profiles.bad").exists());
    s.calls(CAMERA, &ip(9), 23);
    s.tell();
}

/// Whoever is asked for a name chose it.
#[test]
fn hostile_names_stay_short_and_harmless() {
    let mut s = Sim::new();
    s.own("[[rule]]\nname = \"own-names\"\nsays = \"never\"\nstatus = \"provisional\"\nsource = { from = \"owner\" }\nreason = \"No.\"\nfor = { kind = \"camera\" }\n\
        when = { side = \"began\", with = \"outside\", proto = \"tcp\", names = [\"*.shop.example\"] }\n");
    let name = format!("{}\u{1b}[31m\u{202e}.shop.example", "a".repeat(150));
    let v = json!({"ts": s.wall as f64 / 1e6, "uid": "C2", "id.orig_h": ip(CAMERA), "id.orig_p": 50_000,
        "id.resp_h": OUT, "id.resp_p": 443, "server_name": name, "established": true});
    s.event(Format::ZeekSsl, &v);
    s.tell();
    assert_eq!(s.of("profile_notice").len(), 1, "it is not left out");
    for d in s.of("profile_notice") {
        assert!(d.summary.len() < 1500, "{}", d.summary.len());
        assert!(!d.summary.contains(['\u{1b}', '\u{202e}']));
        let e = d.evidence[0].to_string();
        assert!(e.len() < 1500 && !e.contains("\\u001b") && !e.contains('\u{202e}'));
    }
    let v = json!({"ts": s.wall as f64 / 1e6, "uid": "C3", "id.orig_h": ip(CAMERA), "id.orig_p": 50_000,
        "id.resp_h": OUT, "id.resp_p": 443, "server_name": "ads.shop.example", "established": true});
    s.event(Format::ZeekSsl, &v);
    s.tell();
    let all = s.of("profile_notice");
    assert_eq!((all.len(), all[0].observed), (1, 2));
}

/// One packet with the camera's hardware address and an address from outside.
fn forged_as_a_router(s: &mut Sim) {
    let mut v = s.conn(CAMERA, &ip(9), 80, "S");
    v["id.orig_h"] = "198.51.100.7".into();
    s.event(Format::ZeekConn, &v);
}

/// One packet with the camera's address and the hardware address of `n`.
fn forged_address(s: &mut Sim, n: u8) {
    let mut v = s.conn(CAMERA, &ip(9), 80, "S");
    v["orig_l2_addr"] = mac(n).to_string().into();
    s.event(Format::ZeekConn, &v);
}

#[test]
fn a_device_that_one_forged_packet_hides_is_named() {
    let mut s = Sim::new();
    s.name(CAMERA, "Yard");
    forged_as_a_router(&mut s);
    s.none("the packet alone hides nothing");
    s.wall += SECOND;
    s.calls(CAMERA, &ip(9), 23);
    let d = s.unchecked();
    assert_eq!(d.entity, "mac:00:00:5e:00:53:05");
    assert_eq!(d.confidence, Confidence::Low);
    assert!(d.weight.is_empty());
    for says in [
        "\"Yard\" (00:00:5e:00:53:05)",
        "\"Camera\"",
        "not checked",
        "2026-12-01T08:00:01Z",
        "pass on the traffic of others",
        "not_routers",
        "Nothing was done",
    ] {
        assert!(d.summary.contains(says), "{says}: {}", d.summary);
    }
    assert!(s.of("profile_notice").is_empty());

    let mut s = Sim::new();
    forged_address(&mut s, 31);
    s.calls(CAMERA, &ip(9), 23);
    let d = s.unchecked();
    assert_eq!(d.entity, "mac:00:00:5e:00:53:05");
    assert!(d.summary.contains("192.0.2.5"), "{}", d.summary);
    assert_eq!(d.values, ["00:00:5e:00:53:1f"]);
    // What the owner deleted is not named any more.
    s.order(Order::Delete { mac: mac(31) });
    s.tell();
    let file = std::fs::read_to_string(s.dir.path().join("profiles.json")).unwrap();
    assert!(!file.contains("00:00:5e:00:53:1f"), "{file}");
}

#[test]
fn that_a_device_is_not_checked_is_one_report_for_a_day_and_reason() {
    let mut s = Sim::new();
    forged_as_a_router(&mut s);
    for _ in 0..1000 {
        s.wall += SECOND;
        s.calls(CAMERA, OUT, 443);
        s.tell();
    }
    let first = s.unchecked();
    assert!(s.writes < 15, "{}", s.writes);
    // Not again after a restart.
    let now = s.now();
    s.b().work(&s.devices, s.wall, now, true);
    s.crash();
    let writes = s.writes;
    s.tell();
    assert_eq!(s.writes, writes);
    // The next day has its own, and it still says since when.
    s.wall += DAY;
    s.calls(CAMERA, OUT, 443);
    s.tell();
    let all = s.of("profile_unchecked");
    assert_eq!(all.len(), 2);
    let last = all.iter().max_by_key(|d| d.ts_micros).unwrap();
    assert!(
        last.summary.contains("since 2026-12-01T08:00:01Z"),
        "{}",
        last.summary
    );
    assert!(last.ts_micros > first.ts_micros);
    // Both reasons at once are two reports at different times.
    let mut s = Sim::new();
    s.lease(30);
    s.kind(30, Some("camera"));
    forged_address(&mut s, 30);
    s.calls(CAMERA, &ip(9), 23);
    s.tell();
    // Both use the address, and nobody can tell which one is right.
    assert_eq!(s.of("profile_unchecked").len(), 2);
}

#[test]
fn notices_take_no_room_from_what_is_not_checked() {
    let set = Settings {
        reports_per_day: 1,
        reports_per_device: 1,
        ..Settings::default()
    };
    let mut s = Sim::with(set, tw_device::Settings::default(), |_| ());
    s.calls(CAMERA, &ip(9), 23);
    let v = s.conn(CAMERA, &ip(9), 3389, "S");
    s.event(Format::ZeekConn, &v);
    s.tell();
    assert_eq!(s.of("profile_notice").len(), 2);
    forged_as_a_router(&mut s);
    s.calls(CAMERA, &ip(9), 23);
    s.unchecked();
    assert!(s.of("profile_notices").is_empty());
    // Beyond the limit it is counted, and that is told.
    s.calls(30, &ip(9), 80);
    s.kind(30, Some("camera"));
    s.calls(30, &ip(9), 23);
    s.calls(30, &ip(9), 23);
    s.unchecked();
    let more = s.of("profile_unchecked_more");
    assert_eq!((more.len(), more[0].observed), (1, 2));
}

#[test]
fn every_reason_not_to_check_a_device_with_a_kind_is_told() {
    let why = |s: &mut Sim, says: &str| {
        s.calls(CAMERA, &ip(9), 23);
        s.no_notice(says);
        let d = s.unchecked();
        assert!(d.summary.contains(says), "{says}: {}", d.summary);
    };
    let router = tw_device::Settings {
        routers: vec![mac(CAMERA)],
        ..tw_device::Settings::default()
    };
    let mut s = Sim::with(Settings::default(), router, |_| ());
    why(&mut s, "`routers`");
    let ignore = |s: &mut Site| s.ignore = vec!["192.0.2.5/32".parse().unwrap()];
    let mut s = Sim::with(Settings::default(), tw_device::Settings::default(), ignore);
    why(&mut s, "`ignore_sources`");
    let mut s = Sim::new();
    s.calls(30, &ip(9), 80);
    s.kind(30, Some("camera"));
    s.calls(30, &ip(9), 23);
    assert!(s.unchecked().summary.contains("Reserve the address"));
    // What nobody holds against anything is not worth a word.
    let mut s = Sim::new();
    s.kind(CAMERA, None);
    forged_as_a_router(&mut s);
    s.calls(CAMERA, &ip(9), 23);
    s.none("no kind");
    // Nor is a question that the device did not answer: that is not its doing.
    s.kind(CAMERA, Some("camera"));
    let v = s.conn(9, &ip(CAMERA), 80, "S");
    s.event(Format::ZeekConn, &v);
    s.none("it did nothing");
    // Nor what goes to everybody.
    forged_as_a_router(&mut s);
    let mut v = s.conn(CAMERA, "224.0.0.251", 5353, "D");
    v["proto"] = "udp".into();
    s.event(Format::ZeekConn, &v);
    s.none("to everybody");
}

/// A kind that was taken out of a later version.
#[test]
fn a_kind_without_a_profile_is_told() {
    let mut s = Sim::new();
    let now = s.now();
    s.devices.work(now, s.wall, now, true);
    // Only one at a time may have the record open.
    let (set, inside) = (s.devices_set.clone(), s.site.internal.clone());
    let other = s.dir.path().join("other");
    s.devices = tw_device::Book::open(&other, set.clone(), inside.clone(), now).unwrap();
    let mut dirs = vec![s.dir.path().to_path_buf()];
    let mut changed = 0;
    while let Some(d) = dirs.pop() {
        for f in std::fs::read_dir(d).unwrap().map(|f| f.unwrap().path()) {
            if f.is_dir() {
                dirs.push(f);
                continue;
            }
            let text = std::fs::read_to_string(&f).unwrap();
            if text.contains("\"kind\":\"camera\"") {
                std::fs::write(&f, text.replace("\"camera\"", "\"toaster\"")).unwrap();
                changed += 1;
            }
        }
    }
    assert!(changed > 0);
    s.devices = tw_device::Book::open(s.dir.path(), set, inside, now).unwrap();
    s.calls(CAMERA, &ip(9), 23);
    s.no_notice("no profile");
    let d = s.unchecked();
    assert!(
        d.summary.contains("no profile for this kind"),
        "{}",
        d.summary
    );
    assert_eq!(s.status()["left_out"]["no_profile_for_kind"], 1);
}

#[test]
fn what_is_not_checked_goes_with_the_device_and_with_other_guests() {
    let file = |s: &Sim| std::fs::read_to_string(s.dir.path().join("profiles.json")).unwrap();
    let hidden = || {
        let mut s = Sim::new();
        forged_as_a_router(&mut s);
        s.calls(CAMERA, &ip(9), 23);
        s.unchecked();
        assert!(file(&s).contains("00:00:5e:00:53:05"));
        s
    };
    let mut s = hidden();
    s.order(Order::Delete { mac: mac(CAMERA) });
    s.tell();
    assert!(!file(&s).contains("00:00:5e:00:53:05"), "{}", file(&s));
    let mut s = hidden();
    let set = tw_device::Settings {
        guest_networks: vec!["192.0.2.128/25".parse().unwrap()],
        ..tw_device::Settings::default()
    };
    s.site.guests = Guests::new(&set, &s.site.internal);
    s.crash();
    s.tell();
    assert!(!file(&s).contains("00:00:5e:00:53:05"), "{}", file(&s));
}

/// The camera calls Telnet over IPv6.
fn over_ipv6(s: &mut Sim, to: &str) {
    let mut v = s.conn(CAMERA, OUT, 23, "ShADadFf");
    v["id.orig_h"] = "2001:db8:1::5".into();
    v["id.resp_h"] = to.into();
    s.event(Format::ZeekConn, &v);
}

#[test]
fn ipv6_is_not_checked_and_that_is_counted_and_told() {
    let guests = |n: &[&str]| tw_device::Settings {
        guest_networks: n.iter().map(|n| n.parse().unwrap()).collect(),
        ..tw_device::Settings::default()
    };
    // As the README says: only the IPv4 network of guests is named.
    let mut s = Sim::with(Settings::default(), guests(&["192.0.2.128/25"]), |_| ());
    over_ipv6(&mut s, "2001:db8:ffff::80");
    s.no_notice("IPv6");
    assert_eq!(s.status()["left_out"]["ipv6_not_told_from_guests"], 1);
    let d = s.unchecked();
    assert!(d.summary.contains("IPv6"), "{}", d.summary);
    // Another reason at the same moment is a report of its own.
    forged_as_a_router(&mut s);
    s.calls(CAMERA, &ip(9), 23);
    s.tell();
    assert_eq!(s.of("profile_unchecked").len(), 2);
    // Without a hardware address nobody can say whose it is, but it is counted.
    let v = json!({"ts": s.wall as f64 / 1e6, "uid": "C2", "id.orig_h": "2001:db8:1::5", "id.orig_p": 50_000,
        "id.resp_h": "2001:db8:ffff::80", "id.resp_p": 443, "server_name": "a.example", "established": true});
    s.event(Format::ZeekSsl, &v);
    assert_eq!(s.status()["left_out"]["ipv6_not_told_from_guests"], 2);
    // Naming more does not help: no lease gives a device its IPv6 address.
    let inside = |s: &mut Site| s.internal.push("2001:db8:1::/48".parse().unwrap());
    let named = guests(&["192.0.2.128/25", "2001:db8:2::/64"]);
    for set in [guests(&[]), named] {
        let mut s = Sim::with(Settings::default(), set.clone(), |x| {
            inside(x);
            x.guests = Guests::new(&set, &x.internal);
        });
        let inside = s.site.internal.clone();
        let (dir, now) = (s.dir.path().join("v6"), s.now());
        s.devices = tw_device::Book::open(&dir, set.clone(), inside, now).unwrap();
        s.lease(CAMERA);
        s.kind(CAMERA, Some("camera"));
        over_ipv6(&mut s, "2001:db8:ffff::80");
        s.no_notice("IPv6");
        assert_eq!(
            s.status()["left_out"]["ipv6_address_only_seen"],
            1,
            "{}",
            s.status()
        );
        assert!(s.unchecked().summary.contains("IPv6"));
    }
}

/// Behind a router no hardware address shows who it was, and a lease can be forged.
#[test]
fn without_its_own_hardware_address_a_notice_is_weak() {
    let set = tw_device::Settings {
        routers: vec![mac(1)],
        ..tw_device::Settings::default()
    };
    let mut s = Sim::with(Settings::default(), set, |_| ());
    // The camera is said to have been given the address of another one.
    let v = json!({"ts": s.wall as f64 / 1e6, "uids": ["C"], "mac": mac(CAMERA).to_string(),
        "assigned_addr": ip(40), "lease_time": 864_000.0, "msg_types": ["REQUEST", "ACK"]});
    s.event(Format::ZeekDhcp, &v);
    let mut v = s.conn(40, &ip(9), 23, "ShADadFf");
    v["orig_l2_addr"] = mac(1).to_string().into();
    s.event(Format::ZeekConn, &v);
    let d = s.one();
    assert_eq!(d.confidence, Confidence::Low);
    assert!(d.summary.contains("hardware address"), "{}", d.summary);
    assert_eq!(s.status()["without_its_hardware_address"], 1);
}

/// A name is in a record without a hardware address, which can come before the connection.
#[test]
fn a_notice_about_a_name_is_weak() {
    let mut s = Sim::new();
    s.own("[[rule]]\nname = \"own-names\"\nsays = \"never\"\nstatus = \"provisional\"\nsource = { from = \"owner\" }\nreason = \"No.\"\nfor = { kind = \"camera\" }\n\
        when = { side = \"began\", with = \"outside\", proto = \"tcp\", names = [\"*.shop.example\"] }\n");
    let v = json!({"ts": s.wall as f64 / 1e6, "uid": "C3", "id.orig_h": ip(CAMERA), "id.orig_p": 50_000,
        "id.resp_h": OUT, "id.resp_p": 443, "server_name": "ads.shop.example", "established": true});
    s.event(Format::ZeekSsl, &v);
    assert_eq!(s.one().confidence, Confidence::Low);
}

#[test]
fn forged_packets_do_not_hide_who_was_really_reached() {
    let mut s = Sim::new();
    s.calls(CAMERA, &ip(9), 23);
    for n in 0..200 {
        let v = s.conn(CAMERA, &format!("203.0.113.{n}"), 23, "S");
        s.event(Format::ZeekConn, &v);
    }
    s.calls(CAMERA, &ip(10), 23);
    let d = s.one();
    assert_eq!(d.values.len(), 11, "{:?}", d.values);
    assert_eq!(
        d.values[..2],
        ["192.0.2.10 tcp port 23", "192.0.2.9 tcp port 23"]
    );
    assert_eq!(d.values[10], "and others");
}

#[test]
fn the_limits_hold_after_a_restart_and_when_more_is_behind_it() {
    let set = Settings {
        reports_per_device: 1,
        ..Settings::default()
    };
    let mut s = Sim::with(set, tw_device::Settings::default(), |_| ());
    let forged = |s: &mut Sim, port| {
        let v = s.conn(CAMERA, &ip(9), port, "S");
        s.event(Format::ZeekConn, &v);
    };
    forged(&mut s, 23);
    s.tell();
    let now = s.now();
    s.b().work(&s.devices, s.wall, now, true);
    s.crash();
    forged(&mut s, 3389);
    s.one();
    // The first one is sure now, so there is room for one that can be forged.
    s.calls(CAMERA, &ip(9), 23);
    forged(&mut s, 3389);
    s.tell();
    assert_eq!(s.of("profile_notice").len(), 2);

    // But for no other sure one.
    let mut s = Sim::with(s.set.clone(), tw_device::Settings::default(), |_| ());
    forged(&mut s, 23);
    s.calls(CAMERA, &ip(9), 23);
    s.calls(CAMERA, &ip(9), 3389);
    s.one();
    assert_eq!(s.of("profile_notices")[0].observed, 1);
}

#[test]
fn a_clock_that_jumps_and_comes_back_repeats_nothing() {
    let mut s = Sim::new();
    s.calls(CAMERA, &ip(9), 23);
    for _ in 0..3 {
        s.one();
        s.wall += HOUR;
    }
    let now = s.now();
    s.b().work(
        &s.devices,
        s.wall + 40 * DAY,
        now + Duration::from_secs(5),
        false,
    );
    s.wall += 10 * SECOND;
    s.calls(CAMERA, &ip(9), 23);
    assert_eq!(s.one().observed, 2);
    // Nor right after a start with a wrong clock.
    s.crash();
    s.b().work(&s.devices, s.wall + 40 * DAY, s.now(), false);
    s.calls(CAMERA, &ip(9), 23);
    s.calls(CAMERA, &ip(9), 23);
    assert_eq!(s.one().observed, 4);
    // What is really old goes.
    for _ in 0..12 * 24 {
        s.wall += HOUR;
        s.tell();
    }
    let now = s.now();
    s.b().work(&s.devices, s.wall, now, true);
    let file = std::fs::read_to_string(s.dir.path().join("profiles.json")).unwrap();
    assert!(!file.contains("camera-no-telnet"), "{file}");
}

/// Generated, and must not fire: all twelve kinds with what each of them ordinarily does.
#[test]
fn generated_days_of_all_twelve_kinds_give_nothing() {
    // To whom, over what, on which port. "phone" has no kind.
    const EACH: [(&str, &str, u16); 8] = [
        ("gate", "udp", 53),
        ("gate", "tcp", 53),
        ("out", "udp", 123),
        ("gate", "udp", 123),
        ("out", "tcp", 443),
        ("out", "tcp", 80),
        ("gate", "udp", 67),
        ("out", "udp", 443),
    ];
    type Out = &'static [(&'static str, &'static str, u16)];
    // What it begins, and the ports on which others ask it.
    let kinds: [(&str, Out, &[u16]); 12] = [
        (
            "camera",
            &[
                ("nas", "tcp", 445),
                ("nas", "tcp", 22),
                ("out", "tcp", 25),
                ("out", "tcp", 8883),
            ],
            &[80, 443, 554, 8000],
        ),
        (
            "hypervisor",
            &[
                ("nas", "tcp", 2049),
                ("nas", "tcp", 3260),
                ("nas", "tcp", 22),
                ("out", "tcp", 25),
            ],
            &[22, 8006, 3128, 5900, 5985],
        ),
        (
            "management-port",
            &[
                ("nas", "tcp", 445),
                ("nas", "tcp", 2049),
                ("nas", "tcp", 22),
                ("out", "tcp", 25),
            ],
            &[22, 80, 443, 5900],
        ),
        (
            "nas",
            &[
                ("out", "tcp", 22),
                ("out", "tcp", 873),
                ("phone", "tcp", 445),
                ("out", "tcp", 25),
            ],
            &[22, 139, 445, 548, 2049, 5000, 5001],
        ),
        (
            "plug",
            &[
                ("gate", "tcp", 1883),
                ("out", "tcp", 8883),
                ("out", "udp", 32100),
            ],
            &[80, 6668, 9999],
        ),
        (
            "printer",
            &[
                ("nas", "tcp", 445),
                ("nas", "tcp", 22),
                ("out", "tcp", 25),
                ("out", "tcp", 5222),
            ],
            &[80, 443, 515, 631, 9100],
        ),
        (
            "recorder",
            &[
                ("nas", "tcp", 2049),
                ("nas", "tcp", 445),
                ("camera", "tcp", 554),
                ("camera", "tcp", 80),
                ("out", "tcp", 25),
            ],
            &[80, 443, 554, 8000],
        ),
        (
            "speaker",
            &[
                ("nas", "tcp", 445),
                ("out", "tcp", 4070),
                ("phone", "tcp", 1400),
            ],
            &[80, 1400, 1443, 7000, 8009],
        ),
        (
            "switch",
            &[
                ("nas", "tcp", 22),
                ("out", "tcp", 25),
                ("gate", "udp", 514),
                ("gate", "tcp", 8080),
            ],
            &[22, 23, 80, 443, 161],
        ),
        (
            "thermostat",
            &[("out", "tcp", 9543), ("gate", "tcp", 1883)],
            &[80, 443],
        ),
        (
            "tv",
            &[
                ("nas", "tcp", 445),
                ("nas", "tcp", 2049),
                ("phone", "tcp", 3389),
                ("nas", "tcp", 8096),
            ],
            &[8001, 8002, 8008, 9080],
        ),
        (
            "ups",
            &[
                ("out", "tcp", 25),
                ("gate", "udp", 162),
                ("nas", "tcp", 3493),
            ],
            &[80, 443, 3493],
        ),
    ];
    let mut s = Sim::new();
    let phone = 60;
    let place = |k: &str| 20 + kinds.iter().position(|x| x.0 == k).unwrap() as u8;
    s.lease(phone);
    for (k, _, _) in &kinds {
        s.lease(place(k));
        s.kind(place(k), Some(k));
    }
    let udp = |v: &mut Value| (v["proto"], v["history"]) = ("udp".into(), "Dd".into());
    let mut n = 0u64;
    for round in 0..48u8 {
        s.wall += 1800 * SECOND;
        for (kind, begins, asked) in &kinds {
            let me = place(kind);
            for (to, proto, port) in EACH.iter().chain(*begins) {
                s.wall += SECOND / 10;
                let to = match *to {
                    "gate" => ip(1),
                    "out" => format!("203.0.113.{}", 1 + round % 20),
                    "phone" => ip(phone),
                    k => ip(place(k)),
                };
                let mut v = s.conn(me, &to, *port, "ShADadFf");
                if *proto == "udp" {
                    udp(&mut v);
                }
                s.event(Format::ZeekConn, &v);
                n += 1;
            }
            let name = json!({"ts": s.wall as f64 / 1e6, "uid": "C9", "id.orig_h": ip(me), "id.orig_p": 50_000, "proto": "udp",
                "id.resp_h": ip(1), "id.resp_p": 53, "query": format!("{kind}.updates.example"), "qtype_name": "A", "rcode": 0});
            s.event(Format::ZeekDns, &name);
            // Others control it, and one of them goes away without an answer.
            for port in *asked {
                s.wall += SECOND / 10;
                s.calls(phone, &ip(me), *port);
                // Its answer came late or alone: Zeek takes it for the one who began.
                for h in ["^dA", "^hA", "dA"] {
                    let mut v = s.conn(me, &ip(phone), 50_000 + u16::from(round), h);
                    v["id.orig_p"] = (*port).into();
                    s.event(Format::ZeekConn, &v);
                }
                n += 4;
            }
        }
        // The recorder searches for cameras, which it may.
        if round % 12 == 0 {
            for x in 0..45 {
                s.wall += SECOND / 10;
                let v = s.conn(place("recorder"), &ip(100 + x), 554, "S");
                s.event(Format::ZeekConn, &v);
            }
        }
        s.tell();
    }
    s.none("ordinary");
    assert!(s.others.iter().any(|d| d.rule == "host_sweep"));
    let v = s.status();
    assert_eq!(v["events"]["noticed"], 0, "{v}");
    assert!(v["events"]["looked_at"].as_u64() >= Some(n), "{n}: {v}");
    println!(
        "generated: {} lines, {} looked at",
        s.line, v["events"]["looked_at"]
    );
}
