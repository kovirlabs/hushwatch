//! Two capture tools and the gateway report the same connections. Each must
//! count once, from the side that began it, and what a gateway or a DNS
//! server does by nature must not look like an attack.

use serde_json::{Value, json};
use tw_ingest::{Format, read_line};
use tw_rules::{Config, Detection, Rules};

/// 2026-12-01T00:00:00Z.
const T0: i64 = 1_796_083_200;

struct Run(Rules, Vec<Detection>);

impl Run {
    fn new(cfg: &str) -> Run {
        Run(Rules::new(Config::parse(cfg).unwrap()), vec![])
    }
    fn see(&mut self, (f, v): (Format, Value)) {
        let e = read_line(f, &v.to_string()).unwrap();
        self.1.extend(self.0.see(&e, (T0 + 7200) * 1_000_000));
    }
    fn all(events: impl IntoIterator<Item = (Format, Value)>) -> Run {
        let mut r = Run::new("");
        events.into_iter().for_each(|e| r.see(e));
        r.finish();
        r
    }
    fn finish(&mut self) {
        self.1.extend(self.0.finish());
    }
    fn fired(&self) -> Vec<(&str, &str)> {
        self.1.iter().map(|d| (d.rule, d.entity.as_str())).collect()
    }
    fn not_used(&self, why: &str) -> u64 {
        self.0.stats().not_used.get(why).copied().unwrap_or(0)
    }
}

type End<'a> = (&'a str, u16);

fn time(at: i64) -> String {
    format!(
        "2026-12-01T{:02}:{:02}:{:02}.000000+0000",
        at / 3600,
        at / 60 % 60,
        at % 60
    )
}

fn zeek(at: i64, a: End, b: End, proto: &str, history: &str) -> (Format, Value) {
    (
        Format::ZeekConn,
        json!({"ts": (T0 + at) as f64, "uid": "C1", "id.orig_h": a.0, "id.orig_p": a.1, "id.resp_h": b.0,
            "id.resp_p": b.1, "proto": proto, "duration": 1.0, "history": history}),
    )
}

/// `logged` seconds after it began. `flags` are those of the first side.
fn suricata(at: i64, logged: i64, a: End, b: End, proto: &str, flags: &str) -> (Format, Value) {
    (
        Format::SuricataEve,
        json!({"timestamp": time(at + logged), "event_type": "flow", "src_ip": a.0, "src_port": a.1,
            "dest_ip": b.0, "dest_port": b.1, "proto": proto,
            "flow": {"pkts_toserver": 1, "pkts_toclient": 0, "start": time(at), "end": time(at + 1)},
            "tcp": {"tcp_flags": "1b", "tcp_flags_ts": flags, "tcp_flags_tc": "12"}}),
    )
}

fn ipfix(at: i64, a: End, b: End, proto: u8, flags: u64) -> (Format, Value) {
    (
        Format::Flowlanes,
        json!({"event": "flow", "exporter": "192.0.2.1", "export_time": T0 + at + 60, "fields": {
            "sourceIPv4Address": a.0, "destinationIPv4Address": b.0, "protocolIdentifier": proto,
            "sourceTransportPort": a.1, "destinationTransportPort": b.1, "tcpControlBits": flags,
            "flowStartMilliseconds": (T0 + at) * 1000, "flowEndMilliseconds": (T0 + at + 1) * 1000}}),
    )
}

/// One connection as all three report it.
fn thrice(at: i64, a: End, b: End) -> Vec<(Format, Value)> {
    vec![
        ipfix(at, a, b, 6, 0x1b),
        ipfix(at, b, a, 6, 0x1b),
        zeek(at, a, b, "tcp", "ShADadFf"),
        // Twice, as Suricata does for a connection between two VLANs.
        suricata(at, 600, a, b, "TCP", "1b"),
        suricata(at, 600, a, b, "TCP", "1b"),
    ]
}

#[test]
fn a_connection_counts_once_whoever_reports_it() {
    let host = |i: i64| format!("10.0.1.{i}");
    // One short of the threshold, five reports of each.
    let r = Run::all((0..39).flat_map(|i| thrice(i, ("10.0.0.5", 40000), (&host(i), 445))));
    assert_eq!(r.fired(), []);
    assert_eq!(r.not_used("same_connection") + r.not_used("reply"), 39 * 4);
    // At the threshold: one finding, not one for each tool.
    let r = Run::all((0..40).flat_map(|i| thrice(i, ("10.0.0.5", 40000), (&host(i), 445))));
    assert_eq!(r.fired(), [("host_sweep", "addr:10.0.0.5")]);
    assert_eq!(r.1[0].observed, 40);
}

#[test]
fn a_tool_that_reports_later_raises_no_second_finding() {
    let a = ("10.0.0.5", 40000);
    let host = |i: i64| format!("10.0.1.{i}");
    let first = (0..45).map(|i| zeek(i, a, (&host(i), 445), "tcp", "S"));
    // Suricata lets go of the same flows at once, twenty minutes later.
    let later = (0..45).map(|i| suricata(i, 1200 - i, a, (&host(i), 445), "TCP", "02"));
    let r = Run::all(first.chain(later));
    assert_eq!(r.fired(), [("host_sweep", "addr:10.0.0.5")]);
    assert_eq!(r.not_used("same_connection"), 45);
}

#[test]
fn a_restart_of_suricata_is_no_sweep() {
    // A connection every two minutes, all written when it is stopped.
    let r = Run::all((0..45).map(|i| {
        let to = format!("10.0.1.{i}");
        suricata(
            i * 120,
            5400 - i * 120,
            ("10.0.0.5", 40000),
            (&to, 443),
            "TCP",
            "1b",
        )
    }));
    assert_eq!(r.fired(), []);
}

#[test]
fn each_tool_alone_still_finds_a_sweep() {
    let a = ("10.0.0.5", 40000);
    let to = |i: i64| format!("10.0.1.{i}");
    for f in [0, 1, 2] {
        let r = Run::all((0..40).map(|i| match f {
            0 => zeek(i, a, (&to(i), 445), "tcp", "S"),
            1 => suricata(i, 60, a, (&to(i), 445), "TCP", "02"),
            _ => ipfix(i, a, (&to(i), 445), 6, 2),
        }));
        assert_eq!(r.fired(), [("host_sweep", "addr:10.0.0.5")], "{f}");
    }
}

#[test]
fn whoever_saw_the_beginning_is_believed() {
    // Ports that say nothing. The gateway's record of the answer comes first.
    let (server, client) = (("10.0.0.2", 8443), ("10.0.0.5", 20000));
    let mut r = Run::new("[port_sweep]\nthreshold = 2\nwindow_secs = 60");
    r.see(ipfix(0, server, client, 6, 0x1b));
    r.see(zeek(0, client, server, "tcp", "ShADadFf"));
    assert_eq!(r.not_used("same_connection"), 0, "the right side counts");
    r.see(suricata(0, 5, client, server, "TCP", "1b"));
    r.see(ipfix(0, client, server, 6, 0x1b));
    r.finish();
    assert_eq!(r.not_used("same_connection"), 2);
    assert_eq!(r.not_used("reply"), 1);
}

#[test]
fn the_same_ports_again_later_are_a_new_connection() {
    // A slow scan from one port: half of it, a pause, all of it.
    let a = ("10.0.0.5", 40000);
    let scan = |from: i64, n: i64| {
        (0..n).map(move |i| zeek(from + i / 10, a, (&format!("10.0.1.{i}"), 445), "tcp", "S"))
    };
    let r = Run::all(scan(0, 39).chain(scan(600, 40)));
    assert_eq!(r.fired(), [("host_sweep", "addr:10.0.0.5")]);
}

#[test]
fn a_long_connection_that_is_reported_every_minute_is_one() {
    // Connections to 45 hosts, made one by one over three hours, and then
    // reported by the gateway in one go every minute.
    let a = ("10.0.0.5", 40000);
    let to = |i: i64| format!("10.0.1.{i}");
    let mut r = Run::new("");
    for i in 0..45 {
        r.see(ipfix(i * 61, a, (&to(i), 1883), 6, 0x18));
    }
    let after = 45 * 61;
    for i in 0..45 {
        // It went on, so its last record ended where the next one begins.
        let mut e = ipfix(i * 61, a, (&to(i), 1883), 6, 0x18);
        e.1["fields"]["flowEndMilliseconds"] = ((T0 + after) * 1000).into();
        r.see(e);
    }
    for minute in 0..5 {
        for i in 0..45 {
            let mut e = ipfix(after + minute * 60, a, (&to(i), 1883), 6, 0x18);
            e.1["fields"]["flowEndMilliseconds"] = ((T0 + after + minute * 60 + 60) * 1000).into();
            r.see(e);
        }
    }
    assert_eq!(r.fired(), []);
}

// ---- what a gateway and servers do by nature ----

#[test]
fn a_dns_server_or_gateway_that_answers_is_no_sweeper() {
    let gw = "10.0.0.1";
    let client = |i: i64| format!("10.0.1.{i}");
    // The questions were not seen: the sensor had just started, or lost them.
    // Up to four times the threshold that is let pass; see `hiding.rs`.
    let port = |i: i64| 50000 + i as u16;
    let dns = (0..150).map(|i| zeek(i / 10, (gw, 53), (&client(i), port(i)), "udp", "D"));
    assert_eq!(Run::all(dns).fired(), []);
    let one = (0..150).map(|i| suricata(i / 10, 30, (gw, 53), ("10.0.1.9", port(i)), "UDP", "0"));
    assert_eq!(Run::all(one).fired(), []);
    let web = (0..150).map(|i| zeek(i / 10, (gw, 443), (&client(i), port(i)), "tcp", "HAda"));
    assert_eq!(Run::all(web).fired(), []);
    // Connections from before the sensor was started, with data both ways.
    let hub = (0..150).map(|i| zeek(0, (gw, 40000), (&client(i), 6053), "tcp", "DdAa"));
    assert_eq!(Run::all(hub).fired(), []);
}

#[test]
fn a_gateway_that_looks_for_neighbours_or_reports_errors_is_no_sweeper() {
    let icmp = |v6: bool, kind: u16| {
        Run::all((0..60).map(|i| {
            let (a, b) = if v6 {
                ("fd00::1".into(), format!("fd00::1:{i}"))
            } else {
                ("10.0.0.1".to_string(), format!("10.0.1.{i}"))
            };
            let mut e = zeek(i / 10, (&a, kind), (&b, 0), "icmp", "");
            e.1["proto"] = if v6 { "ipv6-icmp" } else { "icmp" }.into();
            e.1.as_object_mut().unwrap().remove("history");
            e
        }))
        .fired()
        .len()
    };
    // Unreachable, neighbour solicitation, router advertisement.
    assert_eq!(
        (icmp(false, 3), icmp(true, 135), icmp(true, 134)),
        (0, 0, 0)
    );
    // Pings are what a sweep is made of.
    assert_eq!((icmp(false, 8), icmp(true, 128)), (1, 1));
}

#[test]
fn a_scan_from_a_low_port_is_seen_by_who_saw_it_begin() {
    let to = |i: i64| format!("10.0.1.{i}");
    let r = Run::all((0..40).map(|i| zeek(i, ("10.0.0.5", 53), (&to(i), 5000), "tcp", "Sr")));
    assert_eq!(r.fired(), [("host_sweep", "addr:10.0.0.5")]);
    let r = Run::all((0..40).map(|i| zeek(i, ("10.0.0.5", 53), (&to(i), 5000), "udp", "Dd")));
    assert_eq!(r.fired(), [("host_sweep", "addr:10.0.0.5")]);
}

#[test]
fn a_sweep_says_whether_questions_or_answers_were_counted() {
    let to = |i: i64| format!("10.0.1.{i}");
    let port = |i: i64| 50000 + i as u16;
    let gw = ("10.0.0.1", 53);
    let mut asked = Run::new("");
    for i in 0..40 {
        asked.see(zeek(i, ("10.0.0.5", 40000), (&to(i), 445), "tcp", "S"));
    }
    let mut answers = Run::new("");
    for i in 0..170 {
        answers.see(zeek(i / 10, gw, (&to(i), port(i)), "udp", "D"));
    }
    answers.finish();
    for (r, questions) in [(&asked, true), (&answers, false)] {
        assert_eq!(r.1.len(), 1);
        assert_eq!(r.1[0].rule, "host_sweep");
        assert_eq!(r.1[0].is_sweep_of_questions(), questions);
    }
    let mut other = asked.1[0].clone();
    other.rule = "canary";
    assert!(!other.is_sweep_of_questions());
}

// ---- canary names ----

const CANARY: &str = "[canary]\ndomains = ['files-old.example']";

fn eve(kind: &str, a: End, b: End, more: Value) -> (Format, Value) {
    let mut v = json!({"timestamp": time(1), "event_type": kind, "src_ip": a.0, "src_port": a.1,
        "dest_ip": b.0, "dest_port": b.1, "proto": "TCP"});
    v.as_object_mut()
        .unwrap()
        .extend(more.as_object().unwrap().clone());
    (Format::SuricataEve, v)
}

fn asks(at: i64, who: &str, whom: &str) -> (Format, Value) {
    let mut e = zeek(at, (who, 50000), (whom, 53), "udp", "Dd");
    e.0 = Format::ZeekDns;
    e.1["query"] = "files-old.example".into();
    e
}

#[test]
fn a_canary_name_is_touched_by_who_asked_not_by_who_answered() {
    let (client, dns, web) = (("10.0.0.7", 50000), ("10.0.0.1", 53), ("10.0.0.3", 80));
    let name = |kind: &str| json!({"dns": {"version": 3, "type": kind, "queries": [{"rrname": "files-old.example"}]}});
    let http = json!({"http": {"hostname": "files-old.example"}, "fileinfo": {"filename": "/"}});
    let mut r = Run::new(CANARY);
    r.see(asks(1, client.0, dns.0));
    r.see(eve("dns", client, dns, name("request")));
    r.see(eve("dns", dns, client, name("response")));
    r.see(eve("http", client, web, http.clone()));
    // The file goes from the server to the client.
    r.see(eve("fileinfo", web, client, http.clone()));
    // The alert is no touch of its own, but goes with the one there is.
    r.see(eve("alert", web, client, http));
    let who = "addr:10.0.0.7";
    assert_eq!(r.fired(), [("canary", who), ("signature_and_canary", who)]);
}

#[test]
fn a_certificate_with_a_canary_name_is_nobodys_touch() {
    let mut r = Run::new(CANARY);
    r.see((
        Format::ZeekX509,
        json!({"ts": T0 as f64, "fingerprint": "ab", "san.dns": ["files-old.example"]}),
    ));
    assert_eq!(r.fired(), []);
}

#[test]
fn a_resolver_that_asks_for_others_can_be_named() {
    let cfg = format!("{CANARY}\nresolvers = ['10.0.0.1/32']");
    let mut r = Run::new(&cfg);
    // Its own question is over first.
    r.see(asks(2, "10.0.0.1", "192.0.2.53"));
    r.see(asks(1, "10.0.0.7", "10.0.0.1"));
    assert_eq!(r.fired(), [("canary", "addr:10.0.0.7")]);
    assert_eq!(r.not_used("resolver"), 1);
    // A resolver that does more than ask is reported like anybody else.
    r.see(eve(
        "http",
        ("10.0.0.1", 50000),
        ("10.0.0.3", 80),
        json!({"http": {"hostname": "files-old.example"}}),
    ));
    assert_eq!(r.fired().len(), 2);
}
