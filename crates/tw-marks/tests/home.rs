//! An ordinary home for a week, and a list with a million entries that come as near
//! to what it does as they can without being the same.

mod common;
use common::*;
use serde_json::json;
use std::fmt::Write;
use tw_event::Event;
use tw_ingest::Format as Line;
use tw_marks::{Format, Matcher};

/// Numbers that look random and are the same each time.
struct Dice(u64);

impl Dice {
    fn next(&mut self, n: u64) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        (z ^ (z >> 31)) % n
    }
}

/// A server that the home uses: every eighth address is one, the rest is for the list.
fn server(i: u64) -> String {
    let n = 0xf000_0000 + 8 * i as u32;
    std::net::Ipv4Addr::from(n).to_string()
}

fn name(i: u64) -> String {
    format!("cdn{i}.service{}.example", i % 300)
}

const SERVERS: u64 = 4_000;
const ENTRIES: u64 = 1_000_000;

fn list() -> String {
    let mut s = String::from(THREATFOX);
    let mut d = Dice(1);
    for i in 0..ENTRIES {
        // Near to a server of the home for the first ones, anywhere for the rest.
        let near = i % (4 * SERVERS);
        let (value, kind) = match i % 10 {
            0..=3 => {
                let a = 0xf000_0000 + 8 * (i as u32) + 1 + (i % 7) as u32;
                (
                    format!(
                        "{}:{}",
                        std::net::Ipv4Addr::from(a),
                        [443, 80, 8443][(i % 3) as usize]
                    ),
                    "ip:port",
                )
            }
            4 => (format!("x{}", name(near)), "domain"),
            5 => (format!("{}.x{i}.example", name(near)), "domain"),
            6 => (format!("a{i}.{}", name(near)), "domain"),
            7 => (format!("service{i}.example.x.example"), "domain"),
            8 => (format!("http://m{i}.example/f{i}"), "url"),
            _ => (
                format!("{:016x}{:016x}", d.next(u64::MAX), d.next(u64::MAX)),
                "md5_hash",
            ),
        };
        let _ = writeln!(
            s,
            "\"2026-12-20 12:00:00\", \"{i}\", \"{value}\", \"{kind}\", \"botnet_cc\", \"win.x\", \"\", \"Made Up {}\", \"\", \"100\", \"False\", \"\", \"\", \"0\", \"x\"",
            i % 500
        );
    }
    s
}

/// What a connection leaves behind: the question, the connection, the hello.
fn visit(d: &mut Dice, ts: f64, out: &mut Vec<Event>) {
    let device = format!("10.0.0.{}", 10 + d.next(30));
    let i = d.next(SERVERS);
    let (to, n) = (server(i), name(i));
    let common = |mut v: serde_json::Value, to: &str, port: u16| {
        v["ts"] = ts.into();
        v["uid"] = "C".into();
        v["id.orig_h"] = device.as_str().into();
        v["id.orig_p"] = (40_000 + i).into();
        v["id.resp_h"] = to.into();
        v["id.resp_p"] = port.into();
        v
    };
    let ask = json!({"proto": "udp", "query": n, "rcode_name": "NOERROR"});
    out.push(read(Line::ZeekDns, common(ask, "10.0.0.1", 53)));
    let plain = d.next(20) == 0;
    let port = if plain { 80 } else { 443 };
    let c = match d.next(10) {
        0 => json!({"proto": "tcp", "history": "S"}),
        1 | 2 => json!({"proto": "udp", "history": "Dd"}),
        _ => json!({"proto": "tcp", "history": DONE}),
    };
    out.push(read(Line::ZeekConn, common(c, &to, port)));
    if plain {
        let h = json!({"host": n, "uri": format!("/f{}", d.next(1_000_000)), "status_code": 200});
        out.push(read(Line::ZeekHttp, common(h, &to, port)));
    } else {
        let h = json!({"version": "TLSv13", "server_name": n, "established": true,
            "ja4": "t13d1516h2_8daaf6152771_02713d6af862"});
        out.push(read(Line::ZeekSsl, common(h, &to, port)));
    }
}

#[test]
fn a_week_against_a_million_entries() {
    let mut set = settings(&[("fox", Format::ThreatfoxCsv)]);
    (set.max_bytes, set.max_all_bytes) = (256 << 20, 256 << 20);
    (set.max_marks, set.max_all_marks) = (2_000_000, 2_000_000);
    let (_l, mut m): (_, Matcher) = with(set, &list());
    let s = &m.status(NOW).lists[0];
    assert_eq!(s.report.used, ENTRIES);
    assert!(s.live as u64 >= ENTRIES, "{}", s.live);
    let mut d = Dice(2);
    let (mut events, mut hits) = (0, 0);
    let mut some = vec![];
    // 20,000 visits a day.
    for n in 0..140_000 {
        some.clear();
        let at = T as f64 - 7.0 * 86_400.0 + f64::from(n) * 604_800.0 / 140_000.0;
        visit(&mut d, at, &mut some);
        for e in &some {
            events += 1;
            hits += m.look(e, (at * 1e6) as i64).len();
        }
    }
    eprintln!("{events} events, {hits} hits");
    assert_eq!((events, hits), (420_000, 0));
    // The list does work: its own entries are found.
    let a = std::net::Ipv4Addr::from(0xf000_0000u32 + 8 * 999_992 + 1);
    assert_eq!(
        m.look(&conn(&a.to_string(), 8443, "tcp", DONE), NOW).len(),
        1
    );
    assert_eq!(m.look(&ssl("xcdn4.service4.example", true), NOW).len(), 1);
}
