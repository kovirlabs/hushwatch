//! What it costs to hold events against the rules of 1,000 devices. Prints a run
//! file.
//!
//! ```text
//! cargo run --release -p tw-profile --example cost -- MACHINE
//! ```

use serde_json::json;
use std::collections::HashMap;
use std::hint::black_box;
use std::net::{IpAddr, Ipv4Addr};
use std::process::Command;
use std::time::Instant;
use tw_event::Event;
use tw_ingest::{Format, read_line};
use tw_profile::{Contact, Counts, Device, Plan, Profiles, Role, SHIPPED, Settings, Side, Site};
use tw_testgen::message::Rng;

const DEVICES: usize = 1_000;
const EVENTS: usize = 100_000;
const ROUNDS: usize = 200;

/// The networks for tests between networks (RFC 2544), as inside ones.
fn inside(n: usize) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(198, 18, (n / 250) as u8, (n % 250 + 1) as u8))
}

fn event(r: &mut Rng) -> Event {
    let from = inside(r.range(0, DEVICES as u64 - 1) as usize);
    let to = match r.range(0, 1) {
        0 => inside(r.range(0, DEVICES as u64 - 1) as usize).to_string(),
        _ => format!("203.0.113.{}", r.range(1, 254)),
    };
    let port = [22, 23, 25, 53, 80, 443, 445, 554, 3389, 8009][r.range(0, 9) as usize];
    let v = json!({"ts": 1.0, "uid": "C1", "id.orig_h": from.to_string(), "id.orig_p": 50_000,
        "id.resp_h": to, "id.resp_p": port, "proto": "tcp", "history": "ShADadFf",
        "orig_ip_bytes": 5_000, "resp_ip_bytes": 5_000});
    read_line(Format::ZeekConn, &v.to_string()).expect("a good line")
}

fn main() {
    let machine = std::env::args().nth(1).unwrap_or_else(|| "?".into());
    let began = Instant::now();
    let p = Profiles::shipped(None, &Settings::default()).expect("good profiles");
    let load = began.elapsed().as_micros() as u64;
    let kinds: Vec<&str> = (SHIPPED.iter().map(|(n, _)| *n))
        .filter_map(|n| n.strip_prefix("kind/")?.strip_suffix(".toml"))
        .collect();
    let began = Instant::now();
    let mut plans: HashMap<IpAddr, Plan> = HashMap::new();
    for n in 0..DEVICES {
        // Every tenth has two kinds.
        let two = if n % 10 == 0 { 2 } else { 1 };
        let kind = |i: usize| kinds[(n + 5 * i) % kinds.len()].to_string();
        let role = |i: usize| Role {
            kind: kind(i),
            ..Role::default()
        };
        let d = Device {
            label: format!("device {n}"),
            roles: (0..two).map(role).collect(),
        };
        plans.insert(inside(n), p.plan(&d));
    }
    let plan = began.elapsed().as_micros() as u64;
    let mut r = Rng::new(1);
    let events: Vec<Event> = (0..EVENTS).map(|_| event(&mut r)).collect();
    let site = Site {
        internal: vec!["198.18.0.0/15".parse().expect("a network")],
    };
    let mut n = Counts::default();
    let mut nanos: Vec<f64> = vec![];
    for _ in 0..ROUNDS {
        let began = Instant::now();
        for e in &events {
            let Some(c) = Contact::read(black_box(e), &site, &mut n) else {
                continue;
            };
            for (a, side) in [(c.ends[0], Side::Began), (c.ends[1], Side::Asked)] {
                if let Some(p) = plans.get(&a) {
                    black_box(p.look(&c, side, true, &mut n));
                }
            }
        }
        nanos.push(began.elapsed().as_nanos() as f64 / EVENTS as f64);
    }
    nanos.sort_by(f64::total_cmp);
    let of = |c: &str, a: &[&str]| {
        let out = Command::new(c).args(a).output().expect(c).stdout;
        String::from_utf8_lossy(&out).trim().to_string()
    };
    let load_avg = std::fs::read_to_string("/proc/loadavg").unwrap_or_default();
    let v = json!({
        "machine": machine, "os": of("uname", &["-sr"]), "arch": std::env::consts::ARCH,
        "rustc": of("rustc", &["--version"]), "commit": of("git", &["rev-parse", "--short", "HEAD"]),
        "command": "cargo run --release -p tw-profile --example cost -- MACHINE",
        "data": "generated", "load_average": load_avg.split(' ').next(),
        "devices": DEVICES, "events": EVENTS, "rounds": ROUNDS, "rules": p.status().rules,
        "what": "read one event, find the devices of both sides, hold it against their rules",
        "ns_per_event": {"fastest": nanos[0].round(), "median": nanos[ROUNDS / 2].round(),
            "slowest": nanos[ROUNDS - 1].round()},
        "looked_at": n.looked_at, "noticed": n.noticed,
        "us_to_load_all_profiles": load, "us_to_make_all_plans": plan,
    });
    println!("{v:#}");
}
