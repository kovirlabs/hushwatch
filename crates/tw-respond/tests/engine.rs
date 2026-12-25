//! What the engine sends is what this program takes.

mod common;

use common::*;
use hushwatch_engine::respond::Asker;
use serde_json::{Value, json};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixListener;
use std::time::{Duration, Instant};
use tw_ingest::{Format, read_line};
use tw_rules::{Config, Rules};

#[test]
fn from_a_canary_through_the_engine() {
    let h = Home::new(LIVE);
    let socket = path(&h, "s");
    let l = UnixListener::bind(&socket).unwrap();
    let core = h.core();
    std::thread::spawn(move || {
        for c in l.incoming() {
            let mut c = c.unwrap();
            let mut line = String::new();
            BufReader::new(c.try_clone().unwrap())
                .read_line(&mut line)
                .unwrap();
            writeln!(c, "{}", core.ask(line.trim().as_bytes()).json()).unwrap();
        }
    });
    let mut rules =
        Rules::new(Config::parse(&format!("[canary]\naccounts = ['{NAME}']\n")).unwrap());
    let (mut asker, thread) = Asker::start(socket);
    let counts = asker.counts();
    let now = START * 1_000_000;
    let at = jiff::Timestamp::from_second(START)
        .unwrap()
        .strftime("%Y-%m-%d %H:%M:%S.000000")
        .to_string();
    let mut see = |src: &str, kind: i64, data: Value| {
        let line = json!({"dst_host": "10.0.0.5", "dst_port": 22, "logdata": data, "logtype": kind,
            "node_id": "c1", "src_host": src, "src_port": 50000, "utc_time": at});
        let e = read_line(Format::Opencanary, &line.to_string()).unwrap();
        let found = rules.see(&e, now);
        asker.offer(rules.proven(&e), &e, &found, now);
    };
    // First he knocks, then guesses, and only then uses what he found, all
    // within a second.
    see("8.8.4.4", 4000, json!({}));
    see(
        "8.8.4.4",
        4002,
        json!({"USERNAME": "root", "PASSWORD": "x".repeat(40_000)}),
    );
    see(
        "8.8.4.4",
        4002,
        json!({"USERNAME": "svc-tape", "PASSWORD": "x"}),
    );
    see(
        "1.0.0.1",
        9001,
        json!({"UserName": "OFFICE\\SVC-TAPE", "Password": "x"}),
    );
    // Uses the canary, without the name.
    see(
        "5.5.5.5",
        4002,
        json!({"USERNAME": "admin", "PASSWORD": "svc-tape"}),
    );
    see(
        "10.0.0.7",
        4002,
        json!({"USERNAME": "svc-tape", "PASSWORD": "x"}),
    );
    let began = Instant::now();
    let total = || {
        let s = counts.status();
        s["answers"]
            .as_object()
            .unwrap()
            .values()
            .map(|n| n.as_u64().unwrap())
            .sum::<u64>()
    };
    while total() < 6 {
        assert!(
            began.elapsed() < Duration::from_secs(60),
            "{}",
            counts.status()
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    drop(asker);
    thread.join().unwrap();
    assert_eq!(
        counts.status()["answers"],
        json!({"planned": 2, "refused": 2, "recorded": 2})
    );
    h.core().tick();
    assert_eq!(h.world.blocked(), ["8.8.4.4", "1.0.0.1"]);
    for f in ["requests.jsonl", "actions.jsonl", "state.json"] {
        assert!(!h.file(f).to_lowercase().contains(NAME), "{f}");
    }
}
