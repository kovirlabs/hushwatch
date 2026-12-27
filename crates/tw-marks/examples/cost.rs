//! What a list of a million entries costs: the time for an event, the memory, and the
//! time to take and to load a list. Everything is made up.
//!
//! `cargo run --release -p tw-marks --example cost -- MACHINE [ENTRIES] [EVENTS]`

use serde_json::{Value, json};
use std::fmt::Write;
use std::hint::black_box;
use std::net::Ipv4Addr;
use std::time::Instant;
use tw_event::Event;
use tw_ingest::{Format as Line, read_line};
use tw_marks::{Format, List, Matcher, Settings, Store};

/// 2026-12-25 12:00 UTC in microseconds.
const NOW: i64 = 1_798_200_000_000_000;
const ROUNDS: usize = 9;

fn run(c: &str, args: &[&str]) -> String {
    let o = std::process::Command::new(c).args(args).output();
    let o = o.map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string());
    o.unwrap_or_default()
}

/// Memory of this program in bytes, where the system says it in /proc.
fn memory() -> Option<u64> {
    let s = std::fs::read_to_string("/proc/self/status").ok()?;
    let l = s.lines().find_map(|l| l.strip_prefix("VmRSS:"))?;
    let k: u64 = l.trim().strip_suffix("kB")?.trim().parse().ok()?;
    Some(k * 1024)
}

/// How much more memory than before a hostile answer of about 100 MB took at its peak,
/// in bytes. The answer itself is in memory twice then: here and in the program.
fn hostile(entry: &str) -> Value {
    let set = Settings {
        lists: vec![List {
            name: "made-up".into(),
            format: Format::ThreatfoxJson,
        }],
        max_bytes: 1 << 30,
        max_all_bytes: 1 << 30,
        max_marks: 2_000_000,
        max_all_marks: 2_000_000,
        ..Settings::default()
    };
    let s = format!("{{\"query_status\": \"ok\", \"data\": [{entry}]}}");
    let peak = || {
        let s = std::fs::read_to_string("/proc/self/status").ok()?;
        let l = s.lines().find_map(|l| l.strip_prefix("VmHWM:"))?;
        l.trim().strip_suffix("kB")?.trim().parse::<u64>().ok()
    };
    // Begins the peak again at what is in use now.
    let _ = std::fs::write("/proc/self/clear_refs", "5");
    let before = memory();
    let r = tw_marks::check(&set, s.as_bytes(), NOW);
    let more = peak()
        .zip(before)
        .map(|(p, b)| (p * 1024).saturating_sub(b));
    json!({"answer_bytes": s.len(), "peak_more_bytes": more, "read": r.is_ok()})
}

/// As ThreatFox has them: 5 addresses with a port, 2 names, 2 links and a file of ten.
fn list(n: u32) -> String {
    let mut s = String::from(
        "# \"first_seen_utc\",\"ioc_id\",\"ioc_value\",\"ioc_type\",\"threat_type\",\"fk_malware\",\"malware_alias\",\"malware_printable\",\"last_seen_utc\",\"confidence_level\",\"is_compromised\",\"reference\",\"tags\",\"anonymous\",\"reporter\"\n",
    );
    for i in 0..n {
        let (value, kind) = match i % 10 {
            0..=4 => (
                format!("{}:8443", Ipv4Addr::from(0xf000_0000 + i)),
                "ip:port",
            ),
            5 | 6 => (format!("host{i}.bad{}.example", i % 9_999), "domain"),
            7 | 8 => (
                format!("http://host{i}.links.example/path/file{i}.bin"),
                "url",
            ),
            _ => (
                format!("{:032x}", u128::from(i) * 0x9e37_79b9_7f4a_7c15),
                "md5_hash",
            ),
        };
        let _ = writeln!(
            s,
            "\"2026-12-24 12:00:00\", \"{i}\", \"{value}\", \"{kind}\", \"botnet_cc\", \"win.x\", \"None\", \"Made Up {}\", \"\", \"100\", \"False\", \"None\", \"tag\", \"0\", \"nobody\"",
            i % 500
        );
    }
    s
}

fn event(f: Line, mut v: Value, to: &str, port: u16) -> Event {
    let more = json!({"ts": 5.0, "uid": "C", "id.orig_h": "10.0.0.5", "id.orig_p": 50000,
        "id.resp_h": to, "id.resp_p": port});
    let all = v.as_object_mut().expect("an object");
    all.extend(more.as_object().expect("an object").clone());
    read_line(f, &v.to_string()).expect("a generated event")
}

/// A visit: the question, the connection, the hello.
fn visits(events: u32) -> Vec<Event> {
    let one = |i: u32| {
        let to = Ipv4Addr::from(0xfa00_0000 + i.wrapping_mul(7919) % 0x00ff_ffff).to_string();
        let name = format!("www.cdn{}.service{}.example", i % 5_003, i % 307);
        let ask = json!({"proto": "udp", "query": name});
        let conn = json!({"proto": "tcp", "history": "ShADadFf"});
        let hello = json!({"version": "TLSv12", "server_name": name, "established": true,
            "ja4": "t13d1516h2_8daaf6152771_02713d6af862", "cert_chain_fps": ["ab".repeat(32)]});
        [
            event(Line::ZeekDns, ask, "10.0.0.1", 53),
            event(Line::ZeekConn, conn, &to, 443),
            event(Line::ZeekSsl, hello, &to, 443),
        ]
    };
    (0..events / 3).flat_map(one).collect()
}

/// Nanoseconds for one event: the median of the rounds, the fastest and the slowest.
fn time(m: &mut Matcher, events: &[Event], hits: usize) -> Value {
    let mut all: Vec<f64> = (0..ROUNDS)
        .map(|_| {
            let t = Instant::now();
            let n: usize = events.iter().map(|e| black_box(m.look(e, NOW)).len()).sum();
            assert_eq!(n, hits);
            t.elapsed().as_nanos() as f64 / events.len() as f64
        })
        .collect();
    all.sort_by(f64::total_cmp);
    json!({"median": all[ROUNDS / 2].round(), "least": all[0].round(), "most": all[ROUNDS - 1].round()})
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let machine = args.first().map_or("MACHINE", |m| m);
    let number = |i: usize, d: u32| args.get(i).map_or(d, |n| n.parse().expect("a number"));
    let (entries, events) = (number(1, 1_000_000), number(2, 300_000));
    let hostile_answers = json!({
        "one_entry_with_many_small_values": hostile(&format!("{{\"tags\": [{}1]}}", "1,".repeat(50_000_000))),
        "one_entry_with_many_fields": hostile(&format!("{{{}\"x\": 1}}", (0..7_000_000).map(|i| format!("\"k{i}\":[],")).collect::<String>())),
        "one_field_with_a_long_value": hostile(&format!("{{\"ioc\": \"{}\"}}", "a".repeat(100_000_000))),
        "one_field_with_a_long_value_and_an_escape": hostile(&format!("{{\"ioc\": \"\\n{}\"}}", "a".repeat(100_000_000))),
        "one_entry_nested_deeply": hostile(&format!("{}{}", "[".repeat(50_000_000), "]".repeat(50_000_000))),
    });
    let load = std::fs::read_to_string("/proc/loadavg").unwrap_or_default();

    let ordinary = visits(events);
    let bad: Vec<Event> = (0..events / 3)
        .map(|i| {
            let i = i * 10 % entries;
            let to = Ipv4Addr::from(0xf000_0000 + i).to_string();
            event(
                Line::ZeekConn,
                json!({"proto": "tcp", "history": "ShADadFf"}),
                &to,
                8443,
            )
        })
        .collect();
    let set = Settings {
        lists: vec![List {
            name: "made-up".into(),
            format: Format::ThreatfoxCsv,
        }],
        never_networks: vec![],
        max_bytes: 1 << 30,
        max_all_bytes: 1 << 30,
        max_marks: 2_000_000,
        max_all_marks: 2_000_000,
        ..Settings::default()
    };
    let dir = tempfile::tempdir().expect("a folder");
    let store = Store::open(dir.path(), set).expect("a store");
    let mut none = store.load(NOW);
    let without = time(&mut none, &ordinary, 0);

    let content = list(entries);
    let bytes = content.len();
    let t = Instant::now();
    let o = store
        .offer("made-up", content.as_bytes(), NOW, false)
        .expect("taken");
    let take = t.elapsed().as_secs_f64();
    assert_eq!(o.report.expect("a report").used, u64::from(entries));
    drop(content);

    let before = memory();
    let t = Instant::now();
    let mut m = store.load(NOW);
    let read = t.elapsed().as_secs_f64();
    let after = memory();
    let t = Instant::now();
    assert!(store.refresh(&mut m, NOW).is_empty());
    let again = t.elapsed().as_secs_f64();
    let s = m.status(NOW);
    let l = s
        .lists
        .iter()
        .find(|l| l.name == "made-up")
        .expect("the list");

    let with = time(&mut m, &ordinary, 0);
    let hits = time(&mut m, &bad, bad.len());
    let command =
        format!("cargo run --release -p tw-marks --example cost -- MACHINE {entries} {events}");
    let v = json!({
        "what": "cost of the lists of known bad marks: generated list, generated events",
        "machine": machine,
        "os": run("uname", &["-srm"]),
        "rust": run("rustc", &["--version"]),
        "command": command,
        "load_average_at_start": load.trim(),
        "entries": entries,
        "marks": l.report.marks,
        "list_bytes": bytes,
        "events": ordinary.len(),
        "rounds": ROUNDS,
        "nanoseconds_per_event": {
            "ordinary_event_no_list": without,
            "ordinary_event": with,
            "listed_connection": hits,
        },
        "memory_bytes": {
            "index": l.memory,
            "of_the_program_grown_by": after.zip(before).map(|(a, b)| a.saturating_sub(b)),
        },
        "hostile_answers": hostile_answers,
        "seconds": {"take_and_write": take, "load": read, "refresh_without_news": again},
    });
    println!("{}", serde_json::to_string_pretty(&v).expect("numbers"));
}
