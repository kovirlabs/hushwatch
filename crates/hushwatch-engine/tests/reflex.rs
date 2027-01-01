//! Reflex on what the engine reads: what leads to Watch, what to Act, and above all
//! what does not. All data is made up, with addresses for documentation.

use hushwatch_engine::reflex::{Book, Line, Settings, Site, address_of};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::Path;
use std::time::{Duration, Instant};
use tw_device::Guests;
use tw_ingest::{Format, read_line};
use tw_reflex::Level;
use tw_rules::{Confidence, Config, Detection, Rules};
use tw_testgen::message::Rng;

const SECOND: i64 = 1_000_000;
const MINUTE: i64 = 60 * SECOND;
const HOUR: i64 = 60 * MINUTE;
const DAY: i64 = 24 * HOUR;
/// 2026-12-01T08:00:00Z
const START: i64 = 1_796_112_000 * SECOND;

const PC: &str = "192.0.2.10";
const SERVER: &str = "192.0.2.20";
const DECOY: &str = "192.0.2.90";
const STRANGER: &str = "203.0.113.9";
const TROJAN: &str = "A Network Trojan was detected";
/// None of these may get out.
const SECRETS: [&str; 3] = ["planted-name", "hunter2-secret", "alice-account"];

fn site() -> Site {
    Site {
        internal: vec!["192.0.2.0/24".parse().unwrap(), "fd00::/8".parse().unwrap()],
        ..Site::default()
    }
}

struct Sim {
    dir: tempfile::TempDir,
    set: Settings,
    site: Site,
    rules: Rules,
    book: Option<Book>,
    wall: i64,
    line: u64,
    start: Instant,
    /// By rule, entity and time, as the engine makes ids.
    index: BTreeMap<(String, String, i64), Detection>,
}

impl Sim {
    fn new() -> Sim {
        Sim::with(Settings::default(), site(), "")
    }

    fn with(set: Settings, site: Site, rules: &str) -> Sim {
        set.check().unwrap();
        let rules = format!("internal = ['192.0.2.0/24', 'fd00::/8']\n{rules}");
        let mut s = Sim {
            // In memory where that is possible: many files are forced to disk here.
            dir: tempfile::tempdir_in("/dev/shm")
                .or_else(|_| tempfile::tempdir())
                .unwrap(),
            set,
            site,
            rules: Rules::new(Config::parse(&rules).unwrap()),
            book: None,
            wall: START,
            line: 0,
            start: Instant::now(),
            index: BTreeMap::new(),
        };
        s.restart();
        s
    }

    fn b(&self) -> &Book {
        self.book.as_ref().unwrap()
    }

    fn now(&self) -> Instant {
        self.start + Duration::from_micros((self.wall - START) as u64)
    }

    fn open(dir: &Path, set: &Settings, site: &Site, wall: i64, now: Instant) -> Book {
        Book::open(dir, set.clone(), site.clone(), wall, now).unwrap()
    }

    /// Opens the file as it is. What was not saved is gone.
    fn restart(&mut self) {
        self.book = None;
        let b = Sim::open(
            self.dir.path(),
            &self.set,
            &self.site,
            self.wall,
            self.now(),
        );
        self.line = self.line.max(b.last_line("x"));
        self.book = Some(b);
    }

    fn save(&self) {
        self.b().work(self.now(), true);
    }

    /// Time goes by, and somebody looks now and then.
    fn pass(&mut self, t: i64) {
        let end = self.wall + t;
        while self.wall < end {
            let step = if end - self.wall > 20 * MINUTE {
                10 * MINUTE
            } else {
                10 * SECOND
            };
            self.wall = (self.wall + step).min(end);
            self.b().tick(self.wall);
        }
    }

    fn say(&mut self, (f, v): (Format, Value)) {
        self.line += 1;
        self.again(self.line, (f, v));
    }

    fn again(&mut self, number: u64, (f, v): (Format, Value)) {
        let e = read_line(f, &v.to_string()).unwrap();
        let found = self.rules.see(&e, self.wall);
        let line = Line {
            input: "x",
            number,
            event: &e,
            found: &found,
            hits: &[],
        };
        self.b().see(line, &self.rules, self.wall, self.now());
    }

    fn told(&self, rule: &'static str, entity: &str) -> bool {
        self.told_as(rule, entity, self.wall, None)
    }

    fn told_as(&self, rule: &'static str, entity: &str, at: i64, who: Option<&str>) -> bool {
        let d = detection(rule, entity, at);
        self.b().told(&d, who.map(ip), self.wall, self.now())
    }

    /// The index takes what is new.
    fn store(&mut self) {
        let h = self.b().reports();
        for d in &h.reports {
            let k = (d.rule.to_string(), d.entity.clone(), d.ts_micros);
            self.index.insert(k, d.clone());
        }
        self.b().stored(h, self.now());
    }

    fn found(&mut self, rule: &str) -> Vec<Detection> {
        self.store();
        let all = self.index.values().filter(|d| d.rule == rule);
        all.cloned().collect()
    }

    fn level(&self, who: &str) -> Level {
        self.b().level(ip(who), self.wall)
    }

    fn file(&self) -> String {
        std::fs::read_to_string(self.dir.path().join("reflex.json")).unwrap_or_default()
    }

    fn status(&self, path: &str) -> u64 {
        let s = self.b().status();
        s.pointer(path).and_then(Value::as_u64).unwrap_or(0)
    }

    // ---- what the sources write ----

    fn kit(&self, kind: &str, src: &str, code: Option<i64>) -> (Format, Value) {
        let sure = code.is_some();
        let mut v = json!({"v": 1, "id": "0123456789abcdef", "tree": "nas", "src": src, "kind": kind,
            "dport": 22, "ts": self.wall as f64 / 1e6, "allowlisted": false, "charge": 6.0,
            "confirmed": if sure { 6.0 } else { 0.0 }});
        if let Some(c) = code {
            v["code"] = c.into();
            v["user"] = SECRETS[0].into();
        }
        (Format::Decoys, v)
    }

    fn canary(&self, logtype: i64, src: &str) -> (Format, Value) {
        let t = jiff::Timestamp::from_microsecond(self.wall).unwrap();
        let v = json!({"dst_host": DECOY, "dst_port": 22, "src_host": src, "src_port": 50_000,
            "logtype": logtype, "node_id": "nas", "utc_time": t.strftime("%Y-%m-%d %H:%M:%S%.6f").to_string(),
            "logdata": {"USERNAME": SECRETS[2], "PASSWORD": SECRETS[1]}});
        (Format::Opencanary, v)
    }

    fn signature(&self, a: &str, b: &str, category: &str) -> (Format, Value) {
        let v = json!({"timestamp": self.time(), "event_type": "alert", "proto": "TCP", "app_proto": "http",
            "src_ip": a, "src_port": 50_000, "dest_ip": b, "dest_port": 80, "direction": "to_server",
            "flow_id": 77, "flow": {"pkts_toserver": 4, "pkts_toclient": 5, "src_ip": a, "dest_ip": b},
            "alert": {"gid": 1, "signature_id": 9_000_001, "signature": "invented", "severity": 1, "category": category}});
        (Format::SuricataEve, v)
    }

    /// Somebody at `src` fails to sign in, as the agent with this number tells it.
    fn failed(&self, agent: &str, src: &str, user: &str) -> (Format, Value) {
        let v = json!({"timestamp": self.time(), "agent": {"id": agent, "name": "server"}, "id": "1.1",
            "rule": {"id": "5710", "description": "failed", "groups": ["authentication_failed"]},
            "data": {"srcip": src, "srcuser": user}});
        (Format::WazuhAlerts, v)
    }

    /// An entry of the gateway's firewall, as deploy/manager stores it.
    fn firewall(&self, src: &str, dst: &str, port: u16) -> (Format, Value) {
        let v = json!({"timestamp": self.time(), "agent": {"id": "000", "name": "manager"}, "id": "1.2",
            "location": "192.0.2.1",
            "rule": {"id": "100623", "level": 3, "description": "UniFi: Firewall blocked",
                "groups": ["hushwatch", "unifi_firewall", "unifi_firewall_blocked"]},
            "data": {"srcip": src, "srcport": "50000", "dstip": dst, "dstport": port.to_string(), "protocol": "TCP",
                "unifi_firewall_rule": "LAN_LAN-D-1", "unifi_firewall_action": "D", "unifi_firewall_policy": "Block"}});
        (Format::WazuhAlerts, v)
    }

    fn spray(&mut self, agent: &str, src: &str, accounts: usize) {
        for n in 0..accounts {
            let l = self.failed(agent, src, &format!("{}-{n}", SECRETS[2]));
            self.say(l);
            self.wall += SECOND;
        }
    }

    fn conn(&self, src: &str, dst: &str, history: &str) -> (Format, Value) {
        let v = json!({"ts": self.wall as f64 / 1e6, "uid": "C", "id.orig_h": src, "id.orig_p": 50_000,
            "id.resp_h": dst, "id.resp_p": 443, "proto": "tcp", "duration": 0.5, "history": history});
        (Format::ZeekConn, v)
    }

    fn time(&self) -> String {
        let t = jiff::Timestamp::from_microsecond(self.wall).unwrap();
        t.strftime("%Y-%m-%dT%H:%M:%S%.6f+0000").to_string()
    }
}

fn detection(rule: &'static str, entity: &str, at: i64) -> Detection {
    Detection {
        rule,
        confidence: Confidence::Low,
        entity: entity.into(),
        ts_micros: at,
        summary: SECRETS.join(" "),
        counted: "",
        observed: 1,
        threshold: 1,
        window_secs: 0,
        weight: vec![],
        values: vec![],
        evidence: vec![],
    }
}

fn ip(a: &str) -> IpAddr {
    a.parse().unwrap()
}

fn entity(a: &str) -> String {
    format!("addr:{a}")
}

/// One event for each vote.
fn votes(s: &mut Sim, channel: &str, who: &str) {
    match channel {
        "decoy" => s.say(s.kit("login_attempt", who, Some(4002))),
        "signature" => {
            let to = if ip(who).is_ipv4() {
                "198.51.100.7"
            } else {
                "2001:db8:7::7"
            };
            s.say(s.signature(who, to, TROJAN));
        }
        "log" => s.spray("003", who, 8),
        _ => unreachable!(),
    }
}

const CHANNELS: [&str; 3] = ["decoy", "signature", "log"];

// ---- what each event is worth ----

#[test]
fn a_decoy_that_is_only_touched_leads_to_watch() {
    let mut s = Sim::new();
    s.say(s.kit("touch", STRANGER, None));
    s.say(s.kit("sweep", PC, None));
    for who in [STRANGER, PC] {
        assert_eq!(s.level(who), Level::Watch);
    }
    assert_eq!(s.status("/with_a_vote"), 0);
    let all = s.found("reflex_watch");
    assert_eq!(all.len(), 2);
    let d = all.iter().find(|d| d.entity == entity(PC)).unwrap();
    assert!(
        d.summary.contains("sent packets to decoy nas"),
        "{}",
        d.summary
    );
    assert!(s.found("reflex_act").is_empty());
}

#[test]
fn a_service_of_a_decoy_that_was_used_is_a_vote_and_one_only() {
    for code in [
        2000, 3000, 4000, 4002, 5000, 6001, 9001, 14001, 17001, 18001,
    ] {
        let mut s = Sim::new();
        s.say(s.kit("interaction", STRANGER, Some(code)));
        assert_eq!(s.status("/with_a_vote"), 1, "{code}");
        s.say(s.canary(code, STRANGER));
        assert_eq!(s.status("/events/evidence/decoy"), 2, "{code}");
        // What the rules say of the same visit does not count once more.
        assert_eq!(s.status("/events/evidence/canary"), 0, "{code}");
        assert_eq!(s.level(STRANGER), Level::Watch);
    }
}

/// Lone packets, UDP, and types nobody knows can be sent in the name of anyone.
#[test]
fn what_can_be_forged_at_a_decoy_has_no_vote() {
    for code in [
        5001, 5002, 5003, 5004, 5005, 10001, 11001, 13001, 15001, 19001, 21000, 99000,
    ] {
        let mut s = Sim::new();
        for kind in ["interaction", "login_attempt", "lead_used"] {
            s.say(s.kit(kind, STRANGER, Some(code)));
        }
        s.say(s.canary(code, STRANGER));
        assert_eq!(s.status("/with_a_vote"), 0, "{code}");
        assert_eq!(s.level(STRANGER), Level::Watch, "{code}");
    }
    // The kit says itself that it is not certain, or it says nothing of it.
    let mut s = Sim::new();
    for confirmed in [json!(0.0), Value::Null, json!("6")] {
        let (f, mut v) = s.kit("lead_used", STRANGER, Some(4002));
        v["confirmed"] = confirmed;
        s.say((f, v));
    }
    let (f, mut v) = s.kit("touch", STRANGER, Some(4002));
    v["code"] = 4002.into();
    s.say((f, v));
    assert_eq!(s.status("/with_a_vote"), 0);
}

#[test]
fn a_planted_name_is_enough_alone_where_it_needs_an_answer_first() {
    for (code, act) in [
        (4002, true),
        (8001, true),
        (9001, true),
        (9002, true),
        // In these the name comes with the first words of the visitor.
        (2000, false),
        (3001, false),
        (17001, false),
    ] {
        let mut s = Sim::new();
        s.say(s.kit("lead_used", STRANGER, Some(code)));
        let level = if act { Level::Act } else { Level::Watch };
        assert_eq!(s.level(STRANGER), level, "{code}");
        assert_eq!(s.found("reflex_act").len(), usize::from(act), "{code}");
    }
    // What is no login with such a name is not, whatever name OpenCanary has.
    let mut s = Sim::with(
        Settings::default(),
        site(),
        "[canary]\naccounts = ['alice-account']",
    );
    s.say(s.canary(4002, STRANGER));
    s.say(s.kit("login_attempt", STRANGER, Some(4002)));
    assert_eq!(s.level(STRANGER), Level::Watch);
}

#[test]
fn a_signature_votes_only_in_a_completed_connection_of_a_listed_kind() {
    let vote = |change: &dyn Fn(&mut Value)| {
        let mut s = Sim::new();
        let (f, mut v) = s.signature(PC, STRANGER, TROJAN);
        change(&mut v);
        s.say((f, v));
        s.status("/with_a_vote") == 1
    };
    assert!(vote(&|_| {}));
    assert!(vote(
        &|v| v["alert"]["category"] = "a network trojan was DETECTED".into()
    ));
    assert!(!vote(
        &|v| v["alert"]["category"] = "Potentially Bad Traffic".into()
    ));
    assert!(!vote(&|v| v["alert"]["category"] = "".into()));
    assert!(!vote(&|v| v["proto"] = "UDP".into()));
    assert!(!vote(&|v| v["app_proto"] = "failed".into()));
    assert!(!vote(&|v| v["flow"]["pkts_toclient"] = 0.into()));
    // It is about the one inside, not about the other end.
    let mut s = Sim::new();
    s.say(s.signature(STRANGER, PC, TROJAN));
    assert_eq!(
        (s.level(PC), s.level(STRANGER)),
        (Level::Watch, Level::Quiet)
    );
}

#[test]
fn many_accounts_vote_only_if_the_machine_tells_of_them_itself() {
    let mut s = Sim::new();
    s.spray("003", STRANGER, 7);
    assert_eq!(s.status("/with_a_vote"), 0);
    // The same ones again are no more accounts.
    s.spray("003", STRANGER, 7);
    assert_eq!(s.status("/with_a_vote"), 0);
    s.spray("004", STRANGER, 8);
    assert_eq!(s.status("/with_a_vote"), 1);
    // The manager repeats what comes over syslog, and Zeek guesses.
    let mut s = Sim::new();
    s.spray("000", STRANGER, 40);
    for _ in 0..40 {
        let mut c = s.conn(STRANGER, SERVER, "ShADadFf");
        c.0 = Format::ZeekSsh;
        c.1["auth_success"] = false.into();
        s.say(c);
    }
    assert_eq!(s.status("/with_a_vote"), 0);
    assert_eq!(s.level(STRANGER), Level::Watch);
}

#[test]
fn accounts_have_to_be_tried_within_ten_minutes() {
    for (gap, vote) in [(80 * SECOND, true), (90 * SECOND, false)] {
        let mut s = Sim::new();
        for n in 0..30 {
            let l = s.failed("003", STRANGER, &format!("u{n}"));
            s.say(l);
            s.wall += gap;
        }
        assert_eq!(s.status("/with_a_vote") == 1, vote, "{gap}");
    }
    // From one source, not from eight.
    let mut s = Sim::new();
    for n in 0..8 {
        let l = s.failed("003", &format!("203.0.113.{n}"), &format!("u{n}"));
        s.say(l);
    }
    assert_eq!(s.status("/with_a_vote"), 0);
}

/// Lines always come a little late.
#[test]
fn what_leads_to_watch_does_so_for_a_line_that_comes_an_hour_late() {
    let cases: [fn(&mut Sim); 3] = [
        |s| {
            let l = s.kit("touch", PC, None);
            s.wall += HOUR;
            s.say(l);
        },
        |s| {
            let l = s.kit("login_attempt", PC, Some(4002));
            s.wall += HOUR;
            s.say(l);
        },
        |s| {
            let l: Vec<_> = (0..60)
                .map(|n| s.conn(PC, &format!("192.0.2.{}", 100 + n), "S"))
                .collect();
            s.wall += HOUR;
            l.into_iter().for_each(|l| s.say(l));
        },
    ];
    for (n, case) in cases.iter().enumerate() {
        let mut s = Sim::new();
        case(&mut s);
        assert_eq!(s.level(PC), Level::Watch, "{n}: {}", s.b().status());
    }
}

// ---- Watch ----

const WEAK: [&str; 6] = [
    "stuffing",
    "new_contact",
    "new_destination",
    "regular_contact",
    "slow_upload",
    "habit_changed",
];

#[test]
fn a_strong_sign_is_enough_alone_and_a_weak_one_never_is() {
    for rule in [
        "host_sweep",
        "port_sweep",
        "spraying",
        "canary",
        "device_conflict",
    ] {
        let mut s = Sim::new();
        s.told(rule, &entity(PC));
        assert_eq!(s.level(PC), Level::Watch, "{rule}");
        s.pass(HOUR - SECOND);
        assert_eq!(s.level(PC), Level::Watch, "{rule}");
        s.pass(SECOND);
        assert_eq!(s.level(PC), Level::Quiet, "{rule}");
        assert_eq!(s.found("reflex_watch").len(), 1);
    }
    for rule in WEAK {
        let mut s = Sim::new();
        for _ in 0..1000 {
            s.told(rule, &entity(PC));
            s.wall += SECOND;
            assert_eq!(s.level(PC), Level::Quiet, "{rule}");
        }
        assert!(s.found("reflex_watch").is_empty());
        assert_eq!(s.status(&format!("/events/evidence/{rule}")), 1000);
    }
}

/// Of any kind, however bad: they are one sign.
#[test]
fn a_thousand_signatures_without_a_vote_are_one_weak_sign() {
    let mut s = Sim::new();
    for n in 0..1000 {
        let (f, mut v) = s.signature(PC, STRANGER, "Potentially Bad Traffic");
        v["alert"]["signature_id"] = (9_000_001 + n % 50).into();
        v["alert"]["severity"] = (1 + n % 3).into();
        s.say((f, v));
        s.wall += SECOND;
        assert_eq!(s.level(PC), Level::Quiet);
    }
    // With something else it is Watch, and the report says what stands.
    s.told("new_contact", &entity(PC));
    assert_eq!(s.level(PC), Level::Watch);
    let all = s.found("reflex_watch");
    let e = &all[0].evidence;
    assert_eq!(e.len(), 2, "{e:#?}");
    assert_eq!(e[0]["sign"], "signature_seen");
    assert_eq!(e[0]["since"], START);
    assert_eq!(e[0]["until"], START + 999 * SECOND + HOUR);
    assert_eq!(e[0]["sources"], json!(["suricata"]));
    assert_eq!(e[1]["sign"], "new_contact");
    assert_eq!(e[1]["sources"], json!(["hushwatch"]));
}

#[test]
fn two_weak_signs_have_to_meet() {
    for restarts in [false, true] {
        for (gap, level) in [(HOUR - SECOND, Level::Watch), (HOUR, Level::Quiet)] {
            let mut s = Sim::new();
            s.told("stuffing", &entity(PC));
            s.pass(gap);
            if restarts {
                s.save();
                s.restart();
            }
            s.told("new_contact", &entity(PC));
            assert_eq!(s.level(PC), level, "{restarts} {gap}");
        }
    }
    // Not on two hosts.
    let s = Sim::new();
    s.told("stuffing", &entity(PC));
    s.told("new_contact", &entity(SERVER));
    assert_eq!((s.level(PC), s.level(SERVER)), (Level::Quiet, Level::Quiet));
}

/// What different rules say of the same thing is one sign.
#[test]
fn one_event_does_not_count_twice() {
    let s = Sim::new();
    for rule in ["slow_upload", "slow_upload_udp"] {
        s.told(rule, &entity(PC));
    }
    // One change is often found in what is proved and in what is not.
    for rule in ["habit_changed", "habit_changed_unproved"] {
        s.told(rule, &entity(DECOY));
    }
    assert_eq!(s.level(DECOY), Level::Quiet);
    assert_eq!(s.status("/events/evidence/habit_changed"), 2);
    // A computer that is switched off is missed in many ways.
    for rule in [
        "agent_silent",
        "lookups_silent",
        "events_missing",
        "job_missed",
        "fading",
    ] {
        s.told(rule, &entity(SERVER));
    }
    s.told("signature", &entity(STRANGER));
    assert_eq!(s.level(PC), Level::Quiet);
    assert_eq!(s.level(SERVER), Level::Quiet);
    // Both words for the same finding of a rule.
    let s = Sim::new();
    s.told("stuffing", &entity(PC));
    s.told("signature_and_stuffing", &entity(PC));
    assert_eq!(s.level(PC), Level::Quiet);
    // Two weak findings of one and the same event.
    let (f, v) = s.signature(SERVER, STRANGER, "Potentially Bad Traffic");
    let e = read_line(f, &v.to_string()).unwrap();
    let see = |number, rule: &'static str| {
        let found = [detection(rule, &entity(SERVER), s.wall)];
        let line = Line {
            input: "x",
            number,
            event: &e,
            found: &found,
            hits: &[],
        };
        s.b().see(line, &s.rules, s.wall, s.now());
    };
    see(1, "late_events");
    assert_eq!(s.level(SERVER), Level::Quiet);
    see(2, "host_sweep");
    assert_eq!(s.level(SERVER), Level::Watch);
    // What no sign belongs to is counted, and nothing else.
    s.told("a_new_rule", &entity(STRANGER));
    assert_eq!(s.status("/events/not_used/other_rule"), 1);
    assert_eq!(s.level(STRANGER), Level::Quiet);
}

/// Reports about many devices, about an account and about the places name no host, even if
/// one is spoken of in the text. With something weak beside them nobody is watched.
#[test]
fn a_changed_habit_of_nobody_in_particular_is_no_sign() {
    let s = Sim::new();
    s.told("new_contact", &entity(PC));
    for (rule, who) in [
        ("habit_changed", "many:habit_changed"),
        ("habit_changed_unproved", "many:habit_changed_unproved"),
        ("habit_changed_unproved", "account:192.0.2.10"),
        ("habits_full", "habits:places"),
    ] {
        s.told(rule, who);
    }
    assert_eq!(s.status("/events/not_used/no_host"), 4);
    // Not even if it had an address.
    s.told("habits_full", &entity(PC));
    assert_eq!(s.status("/events/not_used/other_rule"), 1);
    assert_eq!(s.level(PC), Level::Quiet);
    s.told("habit_changed_unproved", &entity(PC));
    assert_eq!(s.level(PC), Level::Watch);
}

/// How much a host does is no business of this.
#[test]
fn traffic_alone_is_nothing() {
    let mut s = Sim::new();
    let mut r = Rng::new(7);
    for i in 0..1000 {
        let n = if i > 900 { 30 } else { r.range(0, 5) };
        for k in 0..n {
            let l = s.conn(PC, &format!("198.51.100.{}", k % 200), "ShADadFf");
            s.say(l);
        }
        s.pass(10 * SECOND);
        assert_eq!(s.level(PC), Level::Quiet);
    }
    s.store();
    assert!(s.index.is_empty(), "{:#?}", s.index);
}

#[test]
fn the_settings_say_what_is_strong_and_for_how_long() {
    let set: Settings =
        toml::from_str("strong = ['stuffing']\nhold_minutes = 30\nholds = { stuffing = 20 }")
            .unwrap();
    let mut s = Sim::with(set, site(), "");
    s.told("canary", &entity(PC));
    assert_eq!(s.level(PC), Level::Quiet);
    s.told("stuffing", &entity(PC));
    s.pass(20 * MINUTE - SECOND);
    assert_eq!(s.level(PC), Level::Watch);
    s.pass(SECOND);
    assert_eq!(s.level(PC), Level::Quiet);
    s.told("new_contact", &entity(PC));
    s.pass(10 * MINUTE - SECOND);
    assert_eq!(s.level(PC), Level::Watch);
    s.pass(SECOND);
    assert_eq!(s.level(PC), Level::Quiet);
    // The day of a device that is back stays, unless it is named.
    s.told("device_returned", &entity(SERVER));
    s.told("stuffing", &entity(SERVER));
    s.pass(19 * MINUTE);
    assert_eq!(s.level(SERVER), Level::Watch);
    s.told("canary", &entity(SERVER));
    s.pass(23 * HOUR);
    s.told("canary", &entity(SERVER));
    assert_eq!(s.level(SERVER), Level::Watch);
}

/// A restart ends nothing, and what stood is no news after it.
#[test]
fn signs_are_kept_over_a_restart_with_their_times() {
    let mut s = Sim::new();
    s.say(s.kit("touch", PC, None));
    s.told("device_returned", &entity(SERVER));
    s.pass(30 * MINUTE);
    s.save();
    s.restart();
    assert_eq!(s.level(PC), Level::Watch);
    s.pass(30 * MINUTE - SECOND);
    s.save();
    s.restart();
    assert_eq!(s.level(PC), Level::Watch);
    s.pass(SECOND);
    assert_eq!(s.level(PC), Level::Quiet);
    s.pass(23 * HOUR - SECOND);
    assert_eq!(s.level(SERVER), Level::Watch);
    s.pass(SECOND);
    assert_eq!(s.level(SERVER), Level::Quiet);
    assert_eq!(s.found("reflex_watch").len(), 2);
}

#[test]
fn a_report_says_since_when_and_from_whom_also_after_a_restart() {
    let mut s = Sim::new();
    s.told("stuffing", &entity(PC));
    s.pass(40 * MINUTE);
    s.told("stuffing", &entity(PC));
    s.save();
    s.restart();
    s.pass(40 * MINUTE);
    s.told("new_contact", &entity(PC));
    let e = s.found("reflex_watch")[0].evidence.clone();
    assert_eq!(
        (&e[0]["sign"], &e[0]["since"]),
        (&json!("stuffing"), &json!(START))
    );
    assert_eq!(e[0]["last"], START + 40 * MINUTE);
    // Both tell of the same sign. When it was over, only who tells of it now counts.
    let mut s = Sim::new();
    s.say(s.kit("touch", PC, None));
    s.pass(DAY);
    s.say(s.canary(5001, PC));
    let touch = |d: &Detection| {
        let mut all = d.evidence.iter().filter(|e| e["sign"] == "decoy_touched");
        all.next().unwrap()["sources"].clone()
    };
    let all = s.found("reflex_watch");
    assert_eq!(all.len(), 2);
    assert_eq!(touch(&all[0]), json!(["decoys"]));
    assert_eq!(touch(&all[1]), json!(["opencanary"]));
    s.say(s.kit("touch", PC, None));
    s.say(s.kit("lead_used", PC, Some(4002)));
    let act = s.found("reflex_act");
    assert_eq!(touch(&act[0]), json!(["decoys", "opencanary"]));
    // The signs that stand, too, are in it, but are not why it is Act.
    assert_eq!(s.status("/days/2026-12-02/act_by/planted_login"), 1);
}

/// The clock was a day ahead. What stood ends an hour after it was put right.
#[test]
fn a_clock_that_is_put_back_a_day() {
    for restarts in [false, true] {
        let mut s = Sim::new();
        s.wall += DAY;
        s.say(s.kit("touch", PC, None));
        s.wall -= DAY;
        // The engine does this all the time.
        s.b().tick(s.wall);
        if restarts {
            s.b().work(s.start + Duration::from_secs(1), true);
            s.restart();
        }
        s.pass(HOUR - SECOND);
        assert_eq!(s.level(PC), Level::Watch, "{restarts}");
        s.pass(SECOND);
        assert_eq!(s.level(PC), Level::Quiet, "{restarts}");
    }
}

// ---- Act ----

#[test]
fn one_channel_alone_never_leads_to_act() {
    for c in CHANNELS {
        let mut s = Sim::new();
        for _ in 0..300 {
            votes(&mut s, c, PC);
            s.wall += MINUTE;
            assert_ne!(s.level(PC), Level::Act, "{c}");
        }
        assert!(s.found("reflex_act").is_empty());
        assert_eq!(s.status("/act"), 0);
    }
}

#[test]
fn two_channels_lead_to_act_hours_apart_and_in_either_order() {
    for a in CHANNELS {
        for b in CHANNELS.into_iter().filter(|b| *b != a) {
            let mut s = Sim::new();
            votes(&mut s, a, PC);
            s.pass(20 * HOUR);
            assert_ne!(s.level(PC), Level::Act);
            votes(&mut s, b, PC);
            assert_eq!(s.level(PC), Level::Act, "{a} {b}");
            // More of it is no second report.
            votes(&mut s, a, PC);
            votes(&mut s, b, PC);
            let all = s.found("reflex_act");
            assert_eq!(all.len(), 1, "{a} {b}");
            let d = &all[0];
            assert_eq!(d.entity, entity(PC));
            assert!(
                d.summary.contains(a) && d.summary.contains(b),
                "{}",
                d.summary
            );
            assert!(d.summary.contains("Nothing was done"), "{}", d.summary);
            assert_eq!(d.evidence.iter().filter(|e| e["vote"] == true).count(), 2);
        }
    }
}

#[test]
fn votes_of_two_hosts_are_not_put_together() {
    let mut s = Sim::new();
    votes(&mut s, "decoy", PC);
    votes(&mut s, "signature", SERVER);
    votes(&mut s, "log", STRANGER);
    assert_eq!(s.status("/with_a_vote"), 3);
    assert!(s.found("reflex_act").is_empty());
}

#[test]
fn a_vote_lapses_a_day_after_it_was_cast_also_over_a_restart() {
    for restarts in [false, true] {
        for (later, act) in [(DAY - MINUTE, true), (DAY + MINUTE, false)] {
            let mut s = Sim::new();
            votes(&mut s, "decoy", PC);
            s.store();
            for n in 0..4 {
                s.pass(later / 4);
                if restarts && n < 3 {
                    s.save();
                    s.restart();
                }
            }
            votes(&mut s, "signature", PC);
            assert_eq!(s.level(PC) == Level::Act, act, "{restarts} {later}");
            assert_eq!(s.found("reflex_act").len(), usize::from(act));
        }
    }
}

#[test]
fn act_over_a_restart_is_no_news_and_after_it_has_ended_it_is() {
    let mut s = Sim::new();
    votes(&mut s, "decoy", PC);
    votes(&mut s, "signature", PC);
    assert_eq!(s.found("reflex_act").len(), 1);
    s.save();
    s.restart();
    assert_eq!(s.level(PC), Level::Act);
    votes(&mut s, "decoy", PC);
    assert_eq!(s.found("reflex_act").len(), 1);
    s.wall += 25 * HOUR;
    // Nobody has looked in between.
    votes(&mut s, "decoy", PC);
    assert_eq!(s.level(PC), Level::Watch);
    votes(&mut s, "signature", PC);
    assert_eq!(s.found("reflex_act").len(), 2);
}

/// After a standstill everything is read at once. Two votes that were days apart do
/// not meet, and neither does an old one with a new one.
#[test]
fn a_vote_that_is_read_a_day_late_does_not_count() {
    let mut s = Sim::new();
    let old = s.kit("login_attempt", PC, Some(4002));
    s.wall += 2 * DAY;
    let new = s.signature(PC, STRANGER, TROJAN);
    s.wall += HOUR;
    s.say(old);
    s.say(new);
    assert_eq!(s.level(PC), Level::Watch);
    assert_eq!(s.status("/events/votes_too_old"), 1);
    assert_eq!(s.status("/with_a_vote"), 1);
    // Each is still a sign: that of packets to a decoy, or of any signature.
    for (code, level) in [(Some(4002), Level::Watch), (None, Level::Quiet)] {
        let mut s = Sim::new();
        let l = match code {
            Some(_) => s.kit("lead_used", PC, code),
            None => s.signature(PC, STRANGER, TROJAN),
        };
        s.wall += 2 * DAY;
        s.say(l);
        assert_eq!(s.level(PC), level);
        assert_eq!(s.status("/with_a_vote"), 0);
    }
}

/// The clocks of two threads differ by a little, and one line may carry any time.
#[test]
fn a_clock_that_goes_back_and_forth_takes_no_vote_away() {
    let mut s = Sim::new();
    votes(&mut s, "decoy", PC);
    // If each step ahead counted, this would be more than a day.
    for n in 0..4000 {
        s.wall += if n % 2 == 0 {
            -50 * SECOND
        } else {
            50 * SECOND
        };
        s.say(s.kit("touch", PC, None));
        s.b().tick(s.wall);
    }
    let (f, mut v) = s.signature(STRANGER, SERVER, TROJAN);
    v["timestamp"] = "2036-01-01T00:00:00.000000+0000".into();
    s.say((f, v));
    votes(&mut s, "signature", PC);
    assert_eq!(s.level(PC), Level::Act);
}

/// A decoy whose clock is ahead: what it said is forgotten like everything else.
#[test]
fn an_event_from_next_year_does_not_stay_for_a_year() {
    let mut s = Sim::new();
    let (f, mut v) = s.kit("touch", PC, None);
    v["ts"] = ((s.wall + 365 * DAY) as f64 / 1e6).into();
    s.say((f, v));
    assert_eq!(s.found("reflex_watch")[0].evidence.len(), 1);
    s.pass(2 * DAY);
    s.say(s.kit("touch", PC, None));
    let all = s.found("reflex_watch");
    assert_eq!(all.len(), 2);
    assert!(all.iter().all(|d| d.evidence.len() == 1), "{all:#?}");
    let until = all[0].evidence[0]["until"].as_i64().unwrap();
    assert_eq!(until, START + HOUR);
}

// ---- what must not lead to Act ----

/// They come over UDP, and anybody can write them in the name of the gateway.
#[test]
fn no_number_of_firewall_entries_is_a_vote() {
    for voted in [false, true] {
        let mut s = Sim::new();
        if voted {
            votes(&mut s, CHANNELS[0], PC);
        }
        let before = (s.level(PC), s.status("/with_a_vote"));
        // To many hosts, and to many ports of one.
        for n in 0..2000u16 {
            let l = s.firewall(PC, &format!("192.0.2.{}", n % 250), 22);
            s.say(l);
            let l = s.firewall(PC, SERVER, 1 + n);
            s.say(l);
            s.wall += SECOND / 20;
        }
        assert_eq!((s.level(PC), s.status("/with_a_vote")), before);
    }
}

/// Everything that needs no answer, in any number and order, together with one real
/// vote.
#[test]
fn whatever_can_be_forged_never_makes_the_second_vote() {
    for seed in 0..20 {
        let mut s = Sim::with(
            Settings::default(),
            site(),
            "[signatures]\nwazuh_rules = ['100100']\n[canary]\nwazuh_rules = ['100102']",
        );
        let mut r = Rng::new(seed);
        votes(&mut s, CHANNELS[seed as usize % 3], PC);
        for _ in 0..400 {
            let udp = [10001, 11001, 13001, 15001, 19001, 5001, 5004];
            let udp = udp[r.range(0, 6) as usize];
            let mut sig = s.signature(PC, STRANGER, TROJAN);
            match r.range(0, 9) {
                0 => s.say(s.kit("touch", PC, None)),
                1 => s.say(s.kit("sweep", PC, None)),
                2 => s.say(s.kit("lead_used", PC, Some(udp))),
                3 => s.say(s.canary(udp, PC)),
                4 => {
                    sig.1["proto"] = "UDP".into();
                    s.say(sig);
                }
                5 => {
                    sig.1["flow"]["pkts_toclient"] = 0.into();
                    s.say(sig);
                }
                6 => s.spray("000", PC, 9),
                7 => {
                    let rule = ["100100", "100102"][r.range(0, 1) as usize];
                    let (f, mut v) = s.failed("000", PC, "x");
                    v["rule"] = json!({"id": rule, "description": "x"});
                    v["data"]["unifi_risk"] = "high".into();
                    s.say((f, v));
                }
                8 => {
                    for n in 0..40 {
                        let l = s.conn(PC, &format!("192.0.2.{n}"), "S");
                        s.say(l);
                    }
                }
                _ => {
                    let rules = ["device_returned", "device_conflict", "spraying", "canary"];
                    let rule = rules[r.range(0, 3) as usize];
                    s.told(rule, &entity(PC));
                }
            }
            s.pass(r.range(0, 30) as i64 * SECOND);
            assert_ne!(s.level(PC), Level::Act, "{seed}");
        }
        assert!(s.found("reflex_act").is_empty());
        assert_eq!(s.status("/with_a_vote"), 1);
    }
}

// ---- whom nobody looks at ----

#[test]
fn guests_ignored_and_allowlisted_sources_are_left_out() {
    let devices = tw_device::Settings {
        guest_networks: vec!["192.0.2.128/25".parse().unwrap()],
        ..tw_device::Settings::default()
    };
    let internal = site().internal;
    let guests = Guests::new(&devices, &internal);
    let ignore = vec!["203.0.113.0/28".parse().unwrap()];
    let site = Site {
        internal,
        ignore,
        guests,
    };
    let mut s = Sim::with(Settings::default(), site, "");
    let guest = "192.0.2.200";
    for who in [guest, STRANGER] {
        for c in CHANNELS {
            votes(&mut s, c, who);
        }
        s.say(s.kit("lead_used", who, Some(4002)));
        s.told("device_returned", &entity(who));
        s.say(s.conn(who, "198.51.100.1", "ShADadFf"));
        assert_eq!(s.level(who), Level::Quiet);
    }
    for kind in ["lead_used", "touch"] {
        let (f, mut v) = s.kit(kind, PC, (kind == "lead_used").then_some(4002));
        v["allowlisted"] = true.into();
        s.say((f, v));
    }
    s.store();
    assert!(s.index.is_empty(), "{:#?}", s.index);
    assert_eq!(s.status("/hosts"), 0, "{}", s.b().status());
    assert!(s.status("/events/not_used/guests") > 0);
    assert!(s.status("/events/not_used/ignored") > 0);
    s.save();
    assert!(!s.file().contains(guest));
}

/// The VLAN of an event says something about one of its ends only, and nothing about
/// others that a rule finds at that moment.
#[test]
fn a_guest_is_not_at_home_because_of_the_vlan_of_another() {
    let devices = tw_device::Settings {
        guest_networks: vec!["192.0.2.128/25".parse().unwrap()],
        guest_vlans: vec![50],
        ..tw_device::Settings::default()
    };
    let internal = site().internal;
    let guests = Guests::new(&devices, &internal);
    let site = Site {
        internal,
        guests,
        ..Site::default()
    };
    // No network of guests with IPv6 is named, so only the VLAN tells.
    let (home, guest) = ("fd00::1", "fd00::50");
    let mut s = Sim::with(Settings::default(), site, "");
    let hit = |s: &Sim, a: &str, b: &str, vlan: u16| {
        let (f, mut v) = s.signature(a, b, TROJAN);
        v["vlan"] = json!([vlan]);
        (f, v)
    };
    // About both ends, seen where one of them is, whichever that is.
    for (a, b) in [(home, guest), (guest, home)] {
        for vlan in [10, 50] {
            s.say(hit(&s, a, b, vlan));
        }
    }
    // Reports about it come with an event of somebody else.
    let (f, v) = hit(&s, home, "2001:db8::9", 10);
    let e = read_line(f, &v.to_string()).unwrap();
    for rule in ["host_sweep", "signature"] {
        let found = [detection(rule, &entity(guest), s.wall)];
        s.line += 1;
        let line = Line {
            input: "x",
            number: s.line,
            event: &e,
            found: &found,
            hits: &[],
        };
        s.b().see(line, &s.rules, s.wall, s.now());
    }
    s.told("device_returned", &entity(guest));
    // Its own events.
    s.say(hit(&s, guest, "2001:db8::9", 50));
    let mut c = s.conn(guest, "2001:db8::9", "ShADadFf");
    c.1["vlan"] = 50.into();
    s.say(c);
    s.save();
    s.store();
    assert_eq!(s.level(guest), Level::Quiet);
    assert!(!s.file().contains(guest), "{}", s.file());
    assert!(
        !json!(s.index.values().collect::<Vec<_>>())
            .to_string()
            .contains(guest)
    );
    // One whose own network is not named as inside, neither.
    let other = "2001:db8:50::50";
    for to in ["2001:db8::9", home] {
        s.say(hit(&s, other, to, 50));
        s.say(hit(&s, to, other, 50));
    }
    s.save();
    assert!(!s.file().contains(other), "{}", s.file());
    // Those at home are not lost: with IPv6 if they ask somebody outside or are asked,
    // and with IPv4 always.
    assert_eq!(s.level(home), Level::Watch);
    for (a, b, who, vlan) in [
        ("fd00::2", "2001:db8::9", "fd00::2", 10),
        ("2001:db8::9", "fd00::3", "fd00::3", 10),
        (SERVER, STRANGER, SERVER, 10),
        ("192.0.2.31", "192.0.2.32", "192.0.2.31", 10),
        ("192.0.2.33", "192.0.2.34", "192.0.2.34", 10),
    ] {
        s.say(hit(&s, a, b, vlan));
        assert_eq!(s.level(who), Level::Watch, "{who}");
    }
    s.told("device_returned", &entity("192.0.2.35"));
    assert_eq!(s.level("192.0.2.35"), Level::Watch);
}

#[test]
fn guests_who_are_named_later_go_from_the_file() {
    // Everywhere in it: among the hosts, those without a place, and the failed logins.
    let mut s = small();
    let guest = "192.0.2.200";
    s.say(s.kit("lead_used", guest, Some(4002)));
    for n in 1..=10 {
        s.say(s.kit("lead_used", &format!("192.0.2.{}", 200 + n), Some(4002)));
    }
    s.say(s.failed("003", guest, "u"));
    s.save();
    assert!(s.file().contains(guest));
    assert!(s.file().contains("192.0.2.210"));
    let devices = tw_device::Settings {
        guest_networks: vec!["192.0.2.128/25".parse().unwrap()],
        ..tw_device::Settings::default()
    };
    s.site.guests = Guests::new(&devices, &s.site.internal);
    s.restart();
    s.save();
    assert!(!s.file().contains("192.0.2.2"), "{}", s.file());
    assert!(s.found("reflex_act").is_empty());
}

#[test]
fn addresses_of_nobody_are_no_hosts() {
    let mut s = Sim::new();
    for who in [
        "0.0.0.0",
        "255.255.255.255",
        "224.0.0.1",
        "127.0.0.1",
        "::",
        "ff02::1",
    ] {
        s.say(s.kit("lead_used", who, Some(4002)));
    }
    assert_eq!(s.status("/hosts"), 0);
    // One host, however it is written.
    s.say(s.kit("login_attempt", "::ffff:203.0.113.9", Some(4002)));
    votes(&mut s, "log", STRANGER);
    assert_eq!(s.level(STRANGER), Level::Act);
}

// ---- room ----

#[test]
fn a_flood_of_invented_hosts_pushes_out_only_its_like() {
    let set = Settings {
        inside: 50,
        outside: 50,
        ..Settings::default()
    };
    let mut s = Sim::with(set, site(), "");
    let real = "fd00::1";
    s.say(s.conn(real, "2001:db8::9", "ShADadFf"));
    votes(&mut s, "decoy", PC);
    votes(&mut s, "decoy", STRANGER);
    // Afterwards nothing but the vote says that they are real.
    s.save();
    s.restart();
    s.say(s.conn(real, "2001:db8::9", "ShADadFf"));
    s.wall += MINUTE;
    for n in 0..2000 {
        s.say(s.kit("touch", &format!("fd00::2:{n:x}"), None));
        s.say(s.kit("touch", &format!("2001:db8:1:{n:x}::1"), None));
        s.wall += SECOND / 10;
    }
    assert_eq!(s.status("/hosts"), 100);
    assert!(s.status("/events/pushed_out") >= 3900);
    assert_eq!(s.status("/with_a_vote"), 2);
    votes(&mut s, "log", STRANGER);
    votes(&mut s, "log", PC);
    assert_eq!((s.level(PC), s.level(STRANGER)), (Level::Act, Level::Act));
    // A real one that was there all the time is still there: 48 others are not.
    let set = Settings {
        inside: 10,
        ..Settings::default()
    };
    let mut s = Sim::with(set, site(), "");
    for n in 0..10 {
        s.say(s.conn(&format!("fd00::{n}"), "2001:db8::9", "ShADadFf"));
    }
    for n in 0..100 {
        s.say(s.kit("touch", &format!("fd00::2:{n:x}"), None));
    }
    assert_eq!(s.status("/events/without_room"), 100);
    assert_eq!(s.status("/events/pushed_out"), 0);
    // These had no vote to lose.
    assert!(s.found("reflex_lost").is_empty());
    // Somebody who has proven something gets a place all the same.
    votes(&mut s, "decoy", PC);
    assert_eq!(s.status("/with_a_vote"), 1);

    // A real one with a sign, which has not been heard of since the restart.
    let set = Settings {
        inside: 10,
        ..Settings::default()
    };
    let mut s = Sim::with(set, site(), "");
    s.say(s.conn(real, "2001:db8::9", "ShADadFf"));
    s.told("device_returned", &entity(real));
    s.save();
    s.restart();
    for n in 0..100 {
        s.wall += SECOND;
        s.say(s.kit("touch", &format!("fd00::2:{n:x}"), None));
    }
    s.pass(2 * HOUR);
    assert_eq!(s.level(real), Level::Watch);
}

fn small() -> Sim {
    let set = Settings {
        inside: 10,
        outside: 10,
        ..Settings::default()
    };
    Sim::with(set, site(), "")
}

const NETS: [&str; 2] = ["192.0.2", "203.0.113"];

/// The place of the vote that ends first is for a new vote. That one was lost is told
/// once a day.
#[test]
fn a_new_vote_gets_the_place_of_the_one_that_ends_first() {
    for net in NETS {
        let mut s = small();
        let host = |n: u8| format!("{net}.{n}");
        for n in 1..=10 {
            votes(&mut s, "decoy", &host(n));
            s.wall += SECOND;
        }
        // It stands longer now than all others.
        votes(&mut s, "decoy", &host(1));
        assert!(s.found("reflex_lost").is_empty());
        s.wall += SECOND;
        votes(&mut s, "decoy", &host(11));
        assert_eq!(s.status("/with_a_vote"), 10);
        votes(&mut s, "signature", &host(11));
        votes(&mut s, "signature", &host(1));
        assert_eq!(s.level(&host(11)), Level::Act);
        assert_eq!(s.level(&host(1)), Level::Act);
        assert_eq!(s.level(&host(2)), Level::Quiet);
        votes(&mut s, "decoy", &host(12));
        assert_eq!(s.status("/days/2026-12-01/votes_lost"), 2);
        let lost = s.found("reflex_lost");
        assert_eq!(lost.len(), 1);
        assert_eq!(lost[0].entity, "network");
        assert!(s.b().reports().reports.is_empty());
        s.save();
        s.restart();
        s.wall += 25 * HOUR;
        assert_eq!(s.found("reflex_lost").len(), 1);
    }
}

/// Signs, failed logins and votes of others: nobody at Act gives way to them.
#[test]
fn nobody_at_act_is_pushed_out() {
    for net in NETS {
        let mut s = small();
        let host = |n: u8| format!("{net}.{n}");
        for n in 1..=10 {
            s.say(s.kit("lead_used", &host(n), Some(4002)));
        }
        for n in 11..40 {
            s.say(s.kit("touch", &host(n), None));
            s.spray("003", &host(n), 8);
            votes(&mut s, "decoy", &host(n));
        }
        for n in 1..=10 {
            assert_eq!(s.level(&host(n)), Level::Act);
        }
        assert!(s.status("/days/2026-12-01/votes_lost") >= 29);
        assert_eq!(s.found("reflex_lost").len(), 1);
        // A planted login is told all the same, once for a host and day, and only that.
        assert_eq!(s.found("reflex_act").len(), 10);
        for _ in 0..3 {
            s.say(s.kit("lead_used", &host(50), Some(4002)));
            s.wall += MINUTE;
        }
        let all = s.found("reflex_act");
        assert_eq!(all.len(), 11);
        s.save();
        s.restart();
        s.say(s.kit("lead_used", &host(50), Some(4002)));
        assert_eq!(s.found("reflex_act").len(), 11);
        // Not in the place of another.
        for n in 1..=10 {
            assert_eq!(s.level(&host(n)), Level::Act);
        }
        let d = all.iter().find(|d| d.entity == entity(&host(50))).unwrap();
        assert!(d.summary.contains("planted_login"), "{}", d.summary);
        assert_eq!(d.evidence[0]["sign"], "planted_login");
        // Nothing of all this is in the file two days later.
        let l = s.failed("003", &host(50), "u");
        s.say(l);
        s.pass(2 * DAY);
        s.say(s.kit("touch", SERVER, None));
        s.save();
        let f = s.file();
        assert!(f.contains(SERVER) && !f.contains(&host(50)), "{f}");
    }
}

/// One line with IPv6 has more addresses than there are places.
#[test]
fn a_network_outside_has_only_its_share_of_the_places() {
    let set = Settings {
        outside: 50,
        ..Settings::default()
    };
    let mut s = Sim::with(set, site(), "");
    votes(&mut s, "decoy", STRANGER);
    votes(&mut s, "decoy", "2001:db8:0:2::1");
    for n in 1..=1000 {
        s.wall += SECOND;
        votes(&mut s, "decoy", &format!("2001:db8:0:1::{n:x}"));
    }
    assert_eq!(s.status("/hosts"), 18);
    for who in [STRANGER, "2001:db8:0:2::1", "2001:db8:0:1::3e8"] {
        votes(&mut s, "signature", who);
        assert_eq!(s.level(who), Level::Act, "{who}");
    }
    // Inside, one network is the whole house.
    let mut s = Sim::new();
    for n in 1..=100 {
        s.say(s.conn(&format!("fd00::{n:x}"), "2001:db8::1", "ShADadFf"));
    }
    assert_eq!(s.status("/hosts"), 100);
}

/// What a machine says of itself cannot be forged, so it is not pushed out by what can,
/// also not by connections over UDP that somebody seems to have answered.
#[test]
fn failed_logins_are_counted_through_a_flood() {
    for who in [PC, STRANGER, "2001:db8::7"] {
        let mut s = small();
        for n in 0..8 {
            let l = s.failed("003", who, &format!("u{n}"));
            s.say(l);
            for k in 0..40 {
                s.wall += SECOND / 10;
                let k = 40 * n + k;
                s.say(s.kit("touch", &format!("fd00::2:{k:x}"), None));
                s.say(s.kit("touch", &format!("198.51.100.{}", k % 256), None));
                s.say(s.kit("touch", &format!("2001:db8::9:{k:x}"), None));
                let mut c = s.conn(&format!("fd00::3:{k:x}"), "2001:db8::1", "Dd");
                c.1["proto"] = "udp".into();
                s.say(c);
            }
        }
        assert_eq!(s.status("/with_a_vote"), 1, "{who}");
        assert_eq!(s.level(who), Level::Watch, "{who}");
    }
}

/// Failed logins cost little, so they push out no host, and of each other first those
/// that are over, then those with the fewest accounts.
#[test]
fn failed_logins_of_many_push_out_neither_hosts_nor_who_tried_more() {
    let one = |s: &mut Sim, who: &str, n: usize| {
        let l = s.failed("003", who, &format!("u{n}"));
        s.say(l);
        s.wall += SECOND / 10;
    };
    for (net, who) in [("192.0.2", PC), ("203.0.113", STRANGER)] {
        let mut s = small();
        // These are over soon.
        for n in 100..110 {
            (0..3).for_each(|k| one(&mut s, &format!("{net}.{n}"), k));
        }
        s.pass(11 * MINUTE);
        s.told("device_returned", &entity(SERVER));
        one(&mut s, who, 0);
        for n in 120..129 {
            one(&mut s, &format!("{net}.{n}"), 0);
        }
        assert_eq!(s.status("/events/logins_lost"), 0);
        one(&mut s, who, 1);
        for n in 0..100 {
            one(&mut s, &format!("{net}.{}", 130 + n), 0);
        }
        assert_eq!(s.status("/events/logins_lost"), 100);
        assert_eq!(s.status("/hosts"), 1);
        assert_eq!(s.level(SERVER), Level::Watch);
        assert_eq!(s.status("/with_a_vote"), 0);
        (2..8).for_each(|k| one(&mut s, who, k));
        // Its level alone would not show it: a rule reports the spraying, too.
        assert_eq!(s.status("/with_a_vote"), 1);
    }
    // Among equals the oldest: who begins now is not pushed out by the next one.
    let mut s = small();
    for n in 100..110 {
        one(&mut s, &format!("192.0.2.{n}"), 0);
    }
    for k in 0..8 {
        one(&mut s, PC, k);
        for n in 0..5 {
            one(&mut s, &format!("192.0.2.{}", 110 + 5 * k + n), 0);
        }
    }
    assert_eq!(s.status("/with_a_vote"), 1);
    // Those inside take no places outside.
    let lost = s.status("/events/logins_lost");
    one(&mut s, STRANGER, 0);
    one(&mut s, "203.0.113.77", 0);
    assert_eq!(s.status("/events/logins_lost"), lost);
    // One line with IPv6 does not get all of it.
    let mut s = Sim::new();
    one(&mut s, "2001:db8:0:2::1", 0);
    for n in 0..100 {
        one(&mut s, &format!("2001:db8:0:1::{n:x}"), 0);
    }
    assert_eq!(s.status("/events/logins_lost"), 84);
}

// ---- reports of others ----

#[test]
fn a_device_that_is_back_is_watched() {
    let mut s = Sim::new();
    assert!(s.told("device_returned", &entity(PC)));
    assert_eq!(s.level(PC), Level::Watch);
    let all = s.found("reflex_watch");
    assert_eq!(all.len(), 1);
    assert!(all[0].summary.contains("reported as device_returned"));
    // The same report grows, or is handed out again after a crash.
    let first = s.wall;
    s.pass(2 * DAY);
    assert_eq!(s.level(PC), Level::Quiet);
    s.save();
    s.restart();
    assert!(!s.told_as("device_returned", &entity(PC), first, None));
    assert_eq!(s.level(PC), Level::Quiet);
    // Its entity is a hardware address, and somebody else knows the other one.
    let mac = "mac:00:00:5e:00:53:01";
    assert!(s.told_as("device_returned", mac, s.wall, Some(SERVER)));
    assert_eq!(s.level(SERVER), Level::Watch);
    assert!(s.told_as("device_returned", mac, s.wall + 1, None));
    assert_eq!(s.status("/events/not_used/no_host"), 1);
}

#[test]
fn a_hardware_address_leads_to_the_latest_address() {
    let d = tempfile::tempdir().unwrap();
    let set = tw_device::Settings::default();
    let book = tw_device::Book::open(d.path(), set, site().internal, Instant::now()).unwrap();
    let mac = "00:00:5e:00:53:01";
    for (n, a) in ["192.0.2.30", "192.0.2.31", "fe80::1"].iter().enumerate() {
        let at = START + n as i64 * HOUR;
        let to = if a.contains(':') {
            "2001:db8::9"
        } else {
            STRANGER
        };
        let v = json!({"ts": at as f64 / 1e6, "uid": "C", "id.orig_h": a, "id.orig_p": 5, "id.resp_h": to,
            "id.resp_p": 443, "proto": "tcp", "history": "ShADadFf", "conn_state": "SF", "orig_pkts": 5,
            "resp_pkts": 5, "orig_l2_addr": mac, "resp_l2_addr": "00:00:5e:00:53:99"});
        let e = read_line(Format::ZeekConn, &v.to_string()).unwrap();
        book.see(("x", n as u64 + 1), &e, at, Instant::now());
    }
    let of = |e: &str| address_of(&book, e).map(|a| a.to_string());
    assert_eq!(of(&format!("mac:{mac}")).as_deref(), Some("192.0.2.31"));
    assert_eq!(of("mac:00:00:5e:00:53:02"), None);
    assert_eq!(of("addr:192.0.2.31"), None);
    assert_eq!(of("network"), None);
}

#[test]
fn its_own_reports_do_not_feed_it() {
    let mut s = Sim::new();
    for rule in ["reflex_act", "reflex_watch", "reflex_watches"] {
        for _ in 0..10 {
            s.wall += SECOND;
            assert!(!s.told(rule, &entity(PC)));
        }
    }
    assert_eq!((s.level(PC), s.status("/hosts")), (Level::Quiet, 0));
}

#[test]
fn watch_is_reported_once_a_day_and_the_rest_together() {
    let mut s = Sim::new();
    for _ in 0..5 {
        s.say(s.kit("touch", PC, None));
        s.pass(HOUR);
    }
    assert_eq!(s.found("reflex_watch").len(), 1);
    // Also over a restart.
    s.save();
    s.restart();
    s.say(s.kit("touch", PC, None));
    assert_eq!(s.found("reflex_watch").len(), 1);
    assert!(s.found("reflex_watches").is_empty());
    for n in 0..60 {
        s.say(s.kit("touch", &format!("198.51.100.{n}"), None));
        s.store();
    }
    assert_eq!(s.found("reflex_watch").len(), 20);
    let more = s.found("reflex_watches");
    assert_eq!(more.len(), 1);
    // Told again each time it has doubled.
    assert_eq!(more[0].observed, 32);
    assert_eq!(s.status("/days/2026-12-01/more"), 41);
    // Act is told in any number.
    for n in 0..60 {
        s.say(s.kit("lead_used", &format!("198.51.100.{n}"), Some(4002)));
    }
    assert_eq!(s.found("reflex_act").len(), 60);
    s.pass(DAY);
    s.say(s.kit("touch", PC, None));
    assert_eq!(s.found("reflex_watch").len(), 21);
}

// ---- the file ----

/// After a crash lines come again.
#[test]
fn a_line_that_is_read_again_does_not_count_again() {
    let mut s = Sim::new();
    let l = s.signature(PC, STRANGER, "Potentially Bad Traffic");
    s.say(l.clone());
    s.save();
    s.again(s.line, l.clone());
    assert_eq!(s.status("/events/evidence/signature_seen"), 1);
    assert_eq!(s.status("/events/seen_before"), 1);
    s.restart();
    s.again(s.line, l.clone());
    assert_eq!(s.status("/events/evidence/signature_seen"), 1);
    s.say(l);
    assert_eq!(s.status("/events/evidence/signature_seen"), 2);
}

#[test]
fn no_name_and_no_password_is_in_a_report_or_in_the_file() {
    let mut s = Sim::with(
        Settings::default(),
        site(),
        "[canary]\naccounts = ['planted-name', 'alice-account']",
    );
    for who in [PC, STRANGER] {
        for l in [
            s.kit("lead_used", who, Some(4002)),
            s.kit("login_attempt", who, Some(2000)),
            s.canary(4002, who),
            s.canary(5001, who),
            s.signature(who, SERVER, TROJAN),
        ] {
            s.say(l);
        }
        s.spray("003", who, 12);
        s.spray("000", who, 12);
        s.told("new_device", &entity(who));
    }
    s.save();
    s.store();
    let reports: Vec<Value> = s.index.values().map(|d| json!(d)).collect();
    assert!(reports.len() >= 2);
    let all = [
        json!(reports).to_string(),
        s.file(),
        s.b().status().to_string(),
    ];
    for text in &all {
        for secret in SECRETS {
            assert!(!text.contains(secret), "{secret} in {text}");
        }
        // Nobody is given a number.
        assert!(!text.contains("charge"), "{text}");
    }
    // The status is in the index, too: numbers only.
    assert!(!all[2].contains(PC) && !all[2].contains(STRANGER));
    // And what is over is forgotten.
    assert!(s.file().contains(PC));
    s.pass(2 * DAY);
    s.told("devices_full", "network");
    s.save();
    assert!(!s.file().contains(PC), "{}", s.file());
}

/// Killed at any moment, with lines read again and an index that fails: the votes
/// and the reports of Act are the same as without.
#[test]
fn killed_at_any_moment_nothing_is_lost_or_told_twice() {
    for seed in 0..40 {
        let mut r = Rng::new(seed);
        let mut s = Sim::new();
        let mut lines: Vec<(Format, Value)> = vec![];
        for n in 0..60 {
            let who = [PC, SERVER, STRANGER, "198.51.100.3"][r.range(0, 3) as usize];
            let l = match r.range(0, 3) {
                0 => s.kit("login_attempt", who, Some(4002)),
                1 => s.signature(who, "198.51.100.200", TROJAN),
                2 => s.failed("003", who, &format!("u{n}")),
                _ => s.conn(who, "198.51.100.200", "ShADadFf"),
            };
            lines.push(l);
        }
        let whole = {
            let mut s = Sim::new();
            lines.iter().for_each(|l| s.say(l.clone()));
            let all = s.found("reflex_act");
            all.into_iter().map(|d| d.entity).collect::<Vec<_>>()
        };
        let mut at = 0;
        while at < lines.len() {
            for _ in 0..r.range(1, 12) {
                if let Some(l) = lines.get(at) {
                    at += 1;
                    s.again(at as u64, l.clone());
                }
            }
            match r.range(0, 5) {
                0 => s.save(),
                1 => s.store(),
                // The index has them, and nobody noted it.
                2 => {
                    for d in s.b().reports().reports {
                        s.index
                            .insert((d.rule.into(), d.entity.clone(), d.ts_micros), d);
                    }
                }
                _ => {}
            }
            if r.range(0, 2) == 0 {
                s.wall += SECOND;
                s.restart();
                // The rules have forgotten all, too.
                s.rules = Rules::new(Config::parse("internal = ['192.0.2.0/24']").unwrap());
                at = s.b().last_line("x").min(at as u64) as usize;
                at -= (r.range(0, 5) as usize).min(at);
            }
        }
        let mut acts: Vec<_> = s
            .found("reflex_act")
            .into_iter()
            .map(|d| d.entity)
            .collect();
        acts.sort();
        let mut whole = whole;
        whole.sort();
        assert_eq!(acts, whole, "{seed}");
    }
}

#[test]
fn nothing_is_told_that_the_disk_refused() {
    let mut s = Sim::new();
    s.say(s.kit("lead_used", PC, Some(4002)));
    let at = s.now();
    assert!(!s.b().saved_up_to(at));
    // A folder is in the way.
    let new = s.dir.path().join("reflex.new");
    std::fs::create_dir(&new).unwrap();
    assert!(s.b().reports().reports.is_empty());
    assert_eq!(s.status("/save_errors"), 1);
    assert!(!s.b().saved_up_to(at));
    std::fs::remove_dir(&new).unwrap();
    assert_eq!(s.b().reports().reports.len(), 1);
    assert!(s.b().saved_up_to(at));
}

#[test]
fn a_file_that_cannot_be_read_is_put_aside() {
    let mut s = Sim::new();
    std::fs::write(s.dir.path().join("reflex.json"), "{").unwrap();
    s.restart();
    assert_eq!(s.status("/hosts"), 0);
    assert!(s.dir.path().join("reflex.bad").exists());
}

// ---- what the page about attention gets ----

fn order(s: &Sim) -> Vec<(String, Level)> {
    let a = s.b().attention(s.wall);
    let all = a.hosts.iter();
    all.map(|h| (h.who.to_string(), h.level)).collect()
}

#[test]
fn act_is_before_watch_and_then_the_newest_change_is_first() {
    let mut s = Sim::new();
    s.told("new_device", &entity("192.0.2.99"));
    assert!(order(&s).is_empty(), "one weak sign is Quiet");
    s.say(s.kit("lead_used", STRANGER, Some(4002)));
    s.pass(MINUTE);
    for who in ["192.0.2.11", "192.0.2.12", "192.0.2.13"] {
        s.say(s.kit("touch", who, None));
        s.pass(MINUTE);
    }
    let names = |s: &Sim| order(s).into_iter().map(|h| h.0).collect::<Vec<_>>();
    assert_eq!(
        names(&s),
        [STRANGER, "192.0.2.13", "192.0.2.12", "192.0.2.11"]
    );
    // The same sign once more is nothing new, and another one is.
    s.say(s.kit("touch", "192.0.2.12", None));
    assert_eq!(names(&s)[1], "192.0.2.13");
    s.told("new_device", &entity("192.0.2.11"));
    assert_eq!(names(&s)[..2], [STRANGER, "192.0.2.11"]);
    let a = s.b().attention(s.wall);
    let h = a.hosts.iter().find(|h| h.who == ip("192.0.2.11")).unwrap();
    let signs: Vec<_> = h.reasons.iter().map(|r| &*r.sign).collect();
    assert_eq!(
        (signs, h.inside),
        (vec!["decoy_touched", "new_device"], true)
    );
    assert!(!a.hosts[0].inside);
    assert!(h.reasons.iter().all(|r| !r.vote && r.sources.len() == 1));
    // Everything ends by itself.
    s.pass(HOUR);
    assert_eq!(names(&s), [STRANGER]);
    s.pass(DAY);
    assert_eq!(s.b().attention(s.wall), Default::default());
}

#[test]
fn since_when_a_level_holds_is_known_also_after_a_restart() {
    let mut s = Sim::new();
    let since = |s: &Sim| {
        let a = s.b().attention(s.wall);
        (a.hosts[0].level, a.hosts[0].since.unwrap())
    };
    votes(&mut s, "decoy", PC);
    let watch = s.wall;
    assert_eq!(since(&s), (Level::Watch, watch));
    s.pass(HOUR);
    votes(&mut s, "signature", PC);
    let act = s.wall;
    s.pass(HOUR);
    // More of the same does not begin it anew.
    votes(&mut s, "signature", PC);
    assert_eq!(since(&s), (Level::Act, act));
    s.save();
    s.restart();
    assert_eq!(since(&s), (Level::Act, act));
    // The first vote ends while nobody runs, and is not said to have ended at the start.
    s.save();
    s.wall = watch + DAY + 30 * MINUTE;
    s.restart();
    assert_eq!(since(&s), (Level::Watch, watch + DAY));
    s.save();
    s.restart();
    assert_eq!(since(&s), (Level::Watch, watch + DAY));
    // It falls while the engine runs, and somebody looks.
    let mut s = Sim::new();
    votes(&mut s, "decoy", PC);
    s.pass(HOUR);
    votes(&mut s, "signature", PC);
    s.wall = START + DAY + SECOND;
    assert_eq!(since(&s), (Level::Watch, s.wall));
    // A file from before this does not say.
    s.save();
    let mut v: Value = serde_json::from_str(&s.file()).unwrap();
    v["hosts"][PC].as_object_mut().unwrap().remove("level");
    std::fs::write(s.dir.path().join("reflex.json"), v.to_string()).unwrap();
    s.restart();
    let a = s.b().attention(s.wall);
    assert_eq!((a.hosts[0].level, a.hosts[0].since), (Level::Watch, None));
}

#[test]
fn a_limit_leaves_out_watch_first_and_says_how_many() {
    let set = Settings {
        page_hosts: 3,
        inside: 10,
        ..Settings::default()
    };
    let mut s = Sim::with(set, site(), "");
    for n in 1..=2 {
        s.say(s.kit("lead_used", &format!("192.0.2.{n}"), Some(4002)));
    }
    s.pass(MINUTE);
    for n in 11..=15 {
        s.say(s.kit("touch", &format!("192.0.2.{n}"), None));
    }
    let a = s.b().attention(s.wall);
    let levels: Vec<_> = a.hosts.iter().map(|h| h.level).collect();
    assert_eq!(levels, [Level::Act, Level::Act, Level::Watch]);
    assert_eq!((a.left_out, a.full), ([0, 4], [false, false]));
    for n in 3..=12 {
        s.say(s.kit("lead_used", &format!("192.0.2.{n}"), Some(4002)));
    }
    let a = s.b().attention(s.wall);
    assert_eq!((a.left_out, a.full), ([7, 0], [true, false]));
    assert_eq!(a.placeless, 2);
    s.pass(DAY);
    assert_eq!(s.b().attention(s.wall).placeless, 0);
}

/// What was lost would have counted for a day, and midnight does not change that.
#[test]
fn what_was_lost_is_told_for_a_day_and_not_until_midnight() {
    let mut s = small();
    // 23:50 by UTC.
    s.wall = START + 15 * HOUR + 50 * MINUTE;
    for n in 1..=10 {
        s.say(s.kit("lead_used", &format!("192.0.2.{n}"), Some(4002)));
    }
    let lost = |s: &Sim| {
        let a = s.b().attention(s.wall);
        (a.votes_lost, a.placeless)
    };
    assert_eq!(lost(&s), (false, 0));
    votes(&mut s, "decoy", "192.0.2.11");
    s.say(s.kit("lead_used", "192.0.2.12", Some(4002)));
    let at = s.wall;
    assert_eq!(lost(&s), (true, 1));
    s.pass(20 * MINUTE);
    assert_eq!(lost(&s), (true, 1), "after midnight");
    s.save();
    s.restart();
    assert_eq!(lost(&s), (true, 1), "after midnight and a restart");
    s.pass(12 * HOUR);
    // The same one again is still one, and both count from then.
    s.say(s.kit("lead_used", "192.0.2.12", Some(4002)));
    s.wall = at + DAY - SECOND;
    assert_eq!(lost(&s), (true, 1));
    s.wall = at + DAY + HOUR;
    assert_eq!(lost(&s), (true, 1));
    s.wall += DAY;
    assert_eq!(lost(&s), (false, 0));

    // A file from before this only knows the day.
    let mut s = small();
    s.wall = START + 15 * HOUR + 50 * MINUTE;
    for n in 1..=11 {
        s.say(s.kit("lead_used", &format!("192.0.2.{n}"), Some(4002)));
    }
    s.save();
    let mut v: Value = serde_json::from_str(&s.file()).unwrap();
    for k in ["lost_at", "without_place"] {
        assert!(v.as_object_mut().unwrap().remove(k).is_some(), "{k}");
    }
    std::fs::write(s.dir.path().join("reflex.json"), v.to_string()).unwrap();
    s.wall += 20 * MINUTE;
    s.restart();
    assert_eq!(lost(&s), (true, 1));
    s.wall += DAY;
    assert_eq!(lost(&s), (false, 0));
}

/// A decoy that is told a planted name knows that somebody tried it, and no more.
#[test]
fn a_planted_name_was_tried_and_nothing_says_that_it_worked() {
    let mut s = Sim::new();
    s.say(s.kit("lead_used", STRANGER, Some(4002)));
    let a = s.b().attention(s.wall);
    let what = &a.hosts[0].reasons[0].what;
    assert_eq!(what, "tried to log in at decoy nas with a planted name");
}

/// A report that comes late counts from when it is told, but says what it is about.
#[test]
fn a_late_report_says_of_when_it_is() {
    let mut s = Sim::new();
    let at = s.wall - 20 * HOUR;
    assert!(s.told_as("host_sweep", &entity(PC), at, None));
    let of = |s: &Sim| {
        let a = s.b().attention(s.wall);
        (a.hosts[0].reasons[0].since, a.hosts[0].reasons[0].about)
    };
    assert_eq!(of(&s), (s.wall, Some(at)));
    // The earliest of several.
    assert!(s.told_as("host_sweep", &entity(PC), at + HOUR, None));
    assert_eq!(of(&s).1, Some(at));
    s.save();
    s.restart();
    assert_eq!(of(&s).1, Some(at));
    // About a device it is of that device, whatever address it had then.
    let s = Sim::new();
    let device = "mac:00:00:5e:00:53:05";
    assert!(s.told_as("host_sweep", device, at, Some(PC)));
    assert_eq!(of(&s).1, None);
}

#[test]
fn a_guest_and_a_secret_are_not_handed_over() {
    let devices = tw_device::Settings {
        guest_networks: vec!["192.0.2.128/25".parse().unwrap()],
        ..tw_device::Settings::default()
    };
    let internal = site().internal;
    let site = Site {
        guests: Guests::new(&devices, &internal),
        internal,
        ..Site::default()
    };
    let mut s = Sim::with(Settings::default(), site, "");
    for who in ["192.0.2.200", PC] {
        for c in CHANNELS {
            votes(&mut s, c, who);
        }
        s.say(s.kit("lead_used", who, Some(4002)));
    }
    assert_eq!(order(&s), [(PC.to_string(), Level::Act)]);
    let all = format!("{:?}", s.b().attention(s.wall));
    assert!(SECRETS.iter().all(|x| !all.contains(x)), "{all}");
}

#[test]
fn settings_have_limits() {
    let bad = |f: &dyn Fn(&mut Settings)| {
        let mut s = Settings::default();
        f(&mut s);
        s.check().is_err()
    };
    assert!(!bad(&|_| {}));
    assert!(bad(&|s| s.log_accounts = 1));
    assert!(bad(&|s| s.log_secs = 0));
    assert!(bad(&|s| s.inside = 1_000_000));
    assert!(bad(&|s| s.outside = 0));
    assert!(bad(&|s| s.reports_per_day = 0));
    assert!(bad(&|s| s.page_hosts = 0));
    assert!(bad(&|s| s.page_hosts = 1001));
    assert!(bad(&|s| s.hold_minutes = 9));
    assert!(bad(&|s| s.hold_minutes = 1441));
    // A name that is wrong would do nothing, and nobody would notice. A vote is none.
    for (name, known) in [("canary", true), ("canari", false), ("decoy", false)] {
        assert_eq!(bad(&|s| s.strong.push(name.into())), !known);
        assert_eq!(bad(&|s| s.holds.extend([(name.into(), 60)])), !known);
    }
    assert!(bad(&|s| s.holds.extend([("canary".into(), 5)])));
}

/// What is said about devices that keep apart is weak: it is no sign and no vote.
#[test]
fn quiet_devices_lead_to_nothing() {
    use hushwatch_engine::reflex::evidence::of_rule;
    for rule in [
        "connects_without_lookup",
        "announcements_silent",
        "time_sync_silent",
        "time_server_new",
    ] {
        assert_eq!(of_rule(rule), None, "{rule}");
    }
    // The silences of before still are one.
    assert!(of_rule("lookups_silent").is_some());
}

/// What has ended does not come back when the engine is started again, though the day on
/// which it was is still in the file.
#[test]
fn what_was_lost_and_is_over_stays_over() {
    let mut s = small();
    // 01:00 by UTC, so that the day is kept for long.
    s.wall = START + 17 * HOUR;
    for n in 1..=10 {
        s.say(s.kit("lead_used", &format!("192.0.2.{n}"), Some(4002)));
    }
    votes(&mut s, "decoy", "192.0.2.11");
    s.say(s.kit("lead_used", "192.0.2.12", Some(4002)));
    let lost = |s: &Sim| {
        let a = s.b().attention(s.wall);
        (a.votes_lost, a.placeless)
    };
    assert_eq!(lost(&s), (true, 1));
    s.wall += 20 * HOUR;
    s.save();
    s.restart();
    assert_eq!(lost(&s), (true, 1));
    // Only an hour after the day itself would have been over.
    s.wall += 5 * HOUR;
    s.b().tick(s.wall);
    s.say(s.kit("lead_used", "192.0.2.1", Some(4002)));
    assert_eq!(lost(&s), (false, 0));
    s.save();
    s.restart();
    assert_eq!(lost(&s), (false, 0), "after a restart");
}

/// The clock was wrong when it was noted, and was put right since.
#[test]
fn what_was_lost_in_the_future_ends_a_day_after_the_clock_is_right() {
    let mut s = small();
    let real = s.wall;
    s.wall += 30 * DAY;
    for n in 1..=10 {
        s.say(s.kit("lead_used", &format!("192.0.2.{n}"), Some(4002)));
    }
    votes(&mut s, "decoy", "192.0.2.11");
    s.say(s.kit("lead_used", "192.0.2.12", Some(4002)));
    let lost = |s: &Sim| {
        let a = s.b().attention(s.wall);
        (a.votes_lost, a.placeless)
    };
    s.wall = real;
    assert_eq!(lost(&s), (true, 1));
    s.wall += DAY - SECOND;
    assert_eq!(lost(&s), (true, 1));
    s.wall += 2 * SECOND;
    assert_eq!(lost(&s), (false, 0));
}
