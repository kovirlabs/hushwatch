//! Ways to stay unseen by the sweep rules, for each source alone and for all
//! together; and next to each what looks like it and is harmless.

use serde_json::{Value, json};
use tw_ingest::{Format, read_line};
use tw_rules::{Config, Detection, Rules};

/// 2026-12-01T00:00:00Z.
const T0: i64 = 1_796_083_200;

type Line = (Format, Value);
type End<'a> = (&'a str, u16);

fn run(cfg: &str, lines: impl IntoIterator<Item = Line>) -> (Vec<Detection>, Rules) {
    let mut r = Rules::new(Config::parse(cfg).unwrap());
    let mut found = vec![];
    for (f, v) in lines {
        let e = read_line(f, &v.to_string()).unwrap();
        found.extend(r.see(&e, (T0 + 40_000) * 1_000_000));
    }
    found.extend(r.finish());
    (found, r)
}

fn fired(lines: impl IntoIterator<Item = Line>) -> Vec<(&'static str, String)> {
    let mut f: Vec<_> = run("", lines)
        .0
        .into_iter()
        .map(|d| (d.rule, d.entity))
        .collect();
    f.dedup();
    f
}

fn time(at: f64) -> String {
    let (s, us) = (at as i64, (at.fract() * 1e6) as i64);
    format!(
        "2026-12-01T{:02}:{:02}:{:02}.{us:06}+0000",
        s / 3600,
        s / 60 % 60,
        s % 60
    )
}

/// One exchange of packets, as somebody who sees all of it would tell it.
#[derive(Clone, Copy)]
struct Conn<'a> {
    at: f64,
    lasts: f64,
    from: End<'a>,
    to: End<'a>,
    tcp: bool,
    answered: bool,
}

/// Zeek turns a connection around when the port of the first packet's sender
/// is one it knows as a server's and there is no SYN, and writes `^`.
fn zeek(c: Conn) -> Vec<Line> {
    let turned = !c.tcp && c.from.1 < 1024 && c.to.1 >= 1024;
    let (a, b) = if turned {
        (c.to, c.from)
    } else {
        (c.from, c.to)
    };
    let history = match (c.tcp, turned, c.answered) {
        (true, _, true) => "Sr",
        (true, _, false) => "S",
        (false, true, true) => "^dD",
        (false, true, false) => "^d",
        (false, false, true) => "Dd",
        (false, false, false) => "D",
    };
    let proto = if c.tcp { "tcp" } else { "udp" };
    vec![(
        Format::ZeekConn,
        json!({"ts": T0 as f64 + c.at, "uid": "C1", "id.orig_h": a.0, "id.orig_p": a.1, "id.resp_h": b.0,
            "id.resp_p": b.1, "proto": proto, "duration": c.lasts, "history": history}),
    )]
}

fn suricata(c: Conn) -> Vec<Line> {
    let proto = if c.tcp { "TCP" } else { "UDP" };
    let mut v = json!({"timestamp": time(c.at + c.lasts + 30.0), "event_type": "flow", "src_ip": c.from.0,
        "src_port": c.from.1, "dest_ip": c.to.0, "dest_port": c.to.1, "proto": proto,
        "flow": {"pkts_toserver": 1, "pkts_toclient": u8::from(c.answered),
            "start": time(c.at), "end": time(c.at + c.lasts)}});
    if c.tcp {
        v["tcp"] =
            json!({"tcp_flags_ts": "02", "tcp_flags_tc": if c.answered { "14" } else { "00" }});
    }
    vec![(Format::SuricataEve, v)]
}

fn record(at: f64, lasts: f64, a: End, b: End, tcp: bool, flags: u64) -> Line {
    let ms = |t: f64| T0 * 1000 + (t * 1000.0) as i64;
    (
        Format::Flowlanes,
        json!({"event": "flow", "exporter": "192.0.2.1", "export_time": T0 + (at + lasts) as i64 + 15, "fields": {
            "sourceIPv4Address": a.0, "destinationIPv4Address": b.0,
            "protocolIdentifier": if tcp { 6 } else { 17 },
            "sourceTransportPort": a.1, "destinationTransportPort": b.1, "tcpControlBits": flags,
            "flowStartMilliseconds": ms(at), "flowEndMilliseconds": ms(at + lasts)}}),
    )
}

/// Each direction by itself, the answer first.
fn ipfix(c: Conn) -> Vec<Line> {
    let mut v = vec![];
    if c.answered {
        v.push(record(c.at + 0.002, c.lasts, c.to, c.from, c.tcp, 0x14));
    }
    // A gateway may leave the flags out.
    v.push(record(c.at, c.lasts, c.from, c.to, c.tcp, 0));
    v
}

type Tool = fn(Conn) -> Vec<Line>;

fn tools() -> Vec<(&'static str, Vec<Tool>)> {
    vec![
        ("zeek", vec![zeek]),
        ("suricata", vec![suricata]),
        ("flowlanes", vec![ipfix]),
        ("all", vec![ipfix, zeek, suricata]),
        ("all, other order", vec![suricata, zeek, ipfix]),
    ]
}

/// Everything in the order in which it is reported: at its end.
fn told(conns: &[Conn], tools: &[Tool]) -> Vec<Line> {
    let mut c = conns.to_vec();
    c.sort_by(|a, b| (a.at + a.lasts).total_cmp(&(b.at + b.lasts)));
    c.iter()
        .flat_map(|c| tools.iter().flat_map(|t| t(*c)))
        .collect()
}

const BAD: &str = "10.0.0.66";

fn names(n: usize) -> Vec<String> {
    (0..n)
        .map(|i| format!("10.0.{}.{}", 1 + i / 200, 1 + i % 200))
        .collect()
}

// ---- 1: a scan from the port of a server ----

#[test]
fn a_port_scan_from_a_servers_port_is_seen() {
    for (tcp, answered) in [(true, true), (true, false), (false, false), (false, true)] {
        for from in [53, 443] {
            let scan: Vec<Conn> = (0..400)
                .map(|i| Conn {
                    at: f64::from(i) / 10.0,
                    lasts: 0.01,
                    from: (BAD, from),
                    to: ("10.0.0.9", 40000 + i as u16),
                    tcp,
                    answered,
                })
                .collect();
            for (name, t) in tools() {
                let f = fired(told(&scan, &t));
                assert_eq!(
                    f,
                    [("port_sweep", format!("addr:{BAD}"))],
                    "{name} tcp={tcp} answered={answered} from {from}"
                );
            }
        }
    }
}

#[test]
fn a_host_scan_from_a_servers_port_is_seen() {
    let hosts = names(60);
    for (tcp, answered) in [(true, true), (true, false), (false, false), (false, true)] {
        let scan: Vec<Conn> = (0..60)
            .map(|i| Conn {
                at: i as f64 / 2.0,
                lasts: 0.01,
                from: (BAD, 53),
                to: (&hosts[i], 5000),
                tcp,
                answered,
            })
            .collect();
        for (name, t) in tools() {
            let f = fired(told(&scan, &t));
            assert_eq!(
                f,
                [("host_sweep", format!("addr:{BAD}"))],
                "{name} tcp={tcp} answered={answered}"
            );
        }
    }
    // Another port on each host: slower to be believed, but not for ever.
    let hosts = names(400);
    let scan: Vec<Conn> = (0..400)
        .map(|i| Conn {
            at: i as f64 / 10.0,
            lasts: 0.01,
            from: (BAD, 53),
            to: (&hosts[i], 40000 + (i as u16 * 37) % 9000),
            tcp: false,
            answered: false,
        })
        .collect();
    for (name, t) in tools() {
        assert_eq!(
            fired(told(&scan, &t)),
            [("host_sweep", format!("addr:{BAD}"))],
            "{name}"
        );
    }
}

#[test]
fn busy_servers_and_clients_are_no_sweepers() {
    let hosts = names(300);
    // Everybody asks the gateway's DNS, and one client asks all the time.
    // Then they all open the web server's page.
    let ask = |i: usize, from, to, tcp| Conn {
        at: i as f64 / 10.0,
        lasts: 0.05,
        from: (from, 40000 + (i as u16 * 37) % 9000),
        to: (to, if tcp { 443 } else { 53 }),
        tcp,
        answered: true,
    };
    let mut c: Vec<Conn> = Vec::new();
    for (i, host) in hosts.iter().enumerate() {
        c.push(ask(i, host, "10.0.0.1", false));
        c.push(ask(i, "10.0.0.7", "10.0.0.1", false));
        c.push(ask(i, host, "10.0.0.2", true));
        c.push(ask(i, "10.0.0.7", "10.0.0.2", true));
    }
    for (name, t) in tools() {
        assert_eq!(fired(told(&c, &t)), [], "{name}");
    }
}

#[test]
fn addresses_given_out_after_a_power_cut_are_no_sweep() {
    let hosts = names(100);
    let lines = |ask: bool| {
        let mut v = vec![];
        for (i, h) in hosts.iter().enumerate() {
            let at = i as f64 / 10.0;
            let line = |a: End, b: End| {
                json!({"ts": T0 as f64 + at, "uid": "C", "id.orig_h": a.0, "id.orig_p": a.1,
                    "id.resp_h": b.0, "id.resp_p": b.1, "proto": "udp", "duration": 1.0, "history": "D"})
            };
            v.push((Format::ZeekConn, line(("10.0.0.1", 67), (h, 68))));
            if ask {
                let all = ("255.255.255.255", 67);
                v.push((Format::ZeekConn, line(("0.0.0.0", 68), all)));
            }
        }
        v
    };
    assert_eq!(fired(lines(true)), []);
    // Nobody asked, so it is somebody who looks for hosts.
    assert_eq!(
        fired(lines(false)),
        [("host_sweep", "addr:10.0.0.1".into())]
    );
}

// ---- 2: reports that disagree about the direction ----

#[test]
fn a_wrong_guess_does_not_hide_the_other_direction() {
    // Ports that say nothing, and flags that are left out. What comes first
    // is the victims' side, whichever tool says so.
    let hosts = names(50);
    let other = |i: usize| (hosts[i].as_str(), 20000);
    let from = (BAD, 20001);
    let at = |i: usize| i as f64 / 2.0;
    let half = |i: usize, a: End, b: End| {
        json!({"timestamp": time(at(i) + 30.0), "event_type": "flow", "src_ip": a.0, "src_port": a.1,
            "dest_ip": b.0, "dest_port": b.1, "proto": "TCP", "tcp": {"tcp_flags_ts": "10"},
            "flow": {"pkts_toserver": 1, "pkts_toclient": 0, "start": time(at(i)), "end": time(at(i))}})
    };
    let zeek = |i: usize, a: End, b: End| {
        json!({"ts": T0 as f64 + at(i), "uid": "C", "id.orig_h": a.0, "id.orig_p": a.1, "id.resp_h": b.0,
            "id.resp_p": b.1, "proto": "tcp", "duration": 0.1, "history": "A"})
    };
    type Make<'a> = Box<dyn Fn(usize, End, End) -> Line + 'a>;
    let make: Vec<Make> = vec![
        Box::new(|i, a, b| (Format::SuricataEve, half(i, a, b))),
        Box::new(|i, a, b| (Format::ZeekConn, zeek(i, a, b))),
        Box::new(|i, a, b| record(at(i), 0.1, a, b, true, 0x10)),
    ];
    for (x, first) in make.iter().enumerate() {
        for (y, second) in make.iter().enumerate() {
            let lines = (0..50).flat_map(|i| [first(i, other(i), from), second(i, from, other(i))]);
            let f = fired(lines);
            assert!(
                f.contains(&("host_sweep", format!("addr:{BAD}"))),
                "{x} then {y}: {f:?}"
            );
        }
    }
}

// ---- 3: connections that are held open ----

/// A sweep whose connections end one by one much later, while the same host
/// goes on with other things.
fn held<'a>(hosts: &'a [String], every: f64) -> Vec<Conn<'a>> {
    let mut c = vec![];
    for (i, h) in hosts.iter().enumerate() {
        c.push(Conn {
            at: i as f64 / 2.0,
            lasts: 600.0 + i as f64 * every,
            from: (BAD, 40000),
            to: (h, 445),
            tcp: true,
            answered: true,
        });
    }
    for i in 0..400 {
        c.push(Conn {
            at: f64::from(i) * 20.0,
            lasts: 0.1,
            from: (BAD, 41000 + i as u16),
            to: ("10.0.0.1", 53),
            tcp: false,
            answered: true,
        });
    }
    c
}

#[test]
fn a_sweep_that_holds_its_connections_open_is_seen_when_they_end() {
    let hosts = names(50);
    for every in [0.0, 1.0, 100.0] {
        for (name, t) in tools() {
            let (found, r) = run("", told(&held(&hosts, every), &t));
            let f: Vec<_> = found.iter().map(|d| (d.rule, d.entity.as_str())).collect();
            assert_eq!(f, [("host_sweep", "addr:10.0.0.66")], "{name}, {every}");
            assert!(!found[0].evidence.is_empty());
            assert_eq!(r.stats().window_losses.get("late"), None);
        }
    }
}

#[test]
fn long_connections_made_one_by_one_are_no_sweep() {
    // The same number, begun two minutes apart, and all ended at once.
    let hosts = names(50);
    let c: Vec<Conn> = (0..50)
        .map(|i| Conn {
            at: i as f64 * 120.0,
            lasts: 7000.0 - i as f64 * 120.0,
            from: ("10.0.0.7", 40000),
            to: (&hosts[i], 445),
            tcp: true,
            answered: true,
        })
        .collect();
    for (name, t) in tools() {
        assert_eq!(fired(told(&c, &t)), [], "{name}");
    }
}

#[test]
fn what_comes_too_late_to_be_judged_is_reported() {
    // A flood of others has pushed out what was known of that time.
    let hosts = names(50);
    let all = held(&hosts, 1.0);
    let many: Vec<String> = (0..400)
        .map(|i| format!("10.1.{}.{}", i / 200, 1 + i % 200))
        .collect();
    let flood: Vec<Conn> = many
        .iter()
        .enumerate()
        .map(|(i, h)| Conn {
            at: 100.0 + i as f64,
            lasts: 0.1,
            from: (h, 40000),
            to: ("10.0.0.1", 443),
            tcp: true,
            answered: true,
        })
        .collect();
    let mut lines = vec![];
    // Half of the sweep ends early and is forgotten again.
    let (early, late) = all.split_at(20);
    let early: Vec<Conn> = early.iter().map(|c| Conn { lasts: 1.0, ..*c }).collect();
    lines.extend(told(&early, &[zeek]));
    lines.extend(told(&flood, &[zeek]));
    // Of the rest there are never enough within one window.
    let late: Vec<Conn> = (0..50)
        .map(|i| Conn {
            at: i as f64,
            ..all[i]
        })
        .chain(late.iter().filter(|c| !c.tcp).copied())
        .collect();
    lines.extend(told(&late, &[zeek]));
    let cfg = "[limits]\nmax_entities = 100\n[host_sweep]\nthreshold = 25\nwindow_secs = 20";
    let (found, r) = run(cfg, lines);
    let f = found.iter().find(|d| d.rule == "late_events");
    assert_eq!(
        f.map(|d| d.entity.as_str()),
        Some("addr:10.0.0.66"),
        "{found:?}"
    );
    assert!(r.stats().window_losses["late"] >= 25);
}
