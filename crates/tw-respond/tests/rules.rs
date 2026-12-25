//! What is refused, and what holds everything back.

mod common;

use common::*;
use serde_json::{Value, json};
use tw_respond::core::{Answer, RATE};
use tw_respond::state::Phase;

const A: &str = "8.8.4.4";

fn refused(a: &Answer) -> &str {
    match a {
        Answer::Refused(why) => why,
        a => panic!("not refused: {a:?}"),
    }
}

/// The `n`th of many outside addresses.
fn many(n: usize) -> String {
    format!("5.5.{}.{}", n / 250, n % 250 + 1)
}

// ---- modes ----

#[test]
fn dry_run_asks_the_firewall_nothing() {
    for settings in ["", "mode = 'dry-run'\n", "mode = 'off'\n"] {
        let h = Home::new(settings);
        // Somebody else's block, to be found as it was.
        let other = tw_respond::firewall::Held {
            id: None,
            address: "6.6.6.6".parse().unwrap(),
            handle: "x".into(),
        };
        h.world.get().held.push((other, i64::MAX));
        for a in [A, "1.0.0.1", "10.0.0.1"] {
            h.ask(a);
        }
        for _ in 0..5 {
            h.core().tick();
            h.pass(30);
        }
        h.core().undo(|a| a.address.to_string() == A).unwrap();
        h.core().stop(std::time::Duration::ZERO).unwrap();
        h.core().tick();
        h.core().resume().unwrap();
        h.pass(5000);
        h.core().tick();
        let w = h.world.get();
        assert_eq!(w.asked, 0, "{settings:?}: it asked the firewall");
        assert_eq!(w.held.len(), 1);
    }
}

#[test]
fn dry_run_says_what_it_would_do() {
    let h = Home::new("");
    assert!(matches!(h.ask(A), Answer::Planned(_)));
    h.core().tick();
    assert_eq!(h.phase(A), Phase::Active);
    h.pass(3601);
    h.core().tick();
    assert_eq!(h.phase(A), Phase::Ended);
    let log = h.file("actions.jsonl");
    assert!(log.contains("would be blocked (dry-run)") && log.contains("would have ended"));
}

#[test]
fn off_decides_nothing() {
    let h = Home::new("mode = 'off'\n");
    refused(&h.ask(A));
    assert!(h.state().actions.is_empty());
}

/// Nothing that comes in, and no start, makes it live.
#[test]
fn no_request_makes_it_live() {
    let h = Home::new("");
    for (k, v) in [
        ("mode", json!("live")),
        ("live", json!(true)),
        ("tier", json!(2)),
        ("tier", json!(3)),
    ] {
        let mut r = h.touch(A);
        r[k] = v;
        refused(&h.core().ask(r.to_string().as_bytes()));
    }
    h.ask(A);
    for _ in 0..3 {
        h.core().tick();
    }
    assert_eq!(h.world.get().asked, 0);
}

#[test]
fn a_change_back_from_live_frees_everybody() {
    for mode in ["mode = 'dry-run'\n", "mode = 'off'\n"] {
        let mut h = Home::new(LIVE);
        h.ask(A);
        h.core().tick();
        h.settings = mode.into();
        h.core().tick();
        assert!(h.world.blocked().is_empty(), "{mode}");
    }
}

/// What was only tried out does not make the first real block a long one.
#[test]
fn dry_runs_do_not_count_as_a_first_time() {
    let mut h = Home::new("");
    h.ask(A);
    h.core().tick();
    h.pass(4000);
    h.core().tick();
    h.settings = LIVE.into();
    h.ask(A);
    assert_eq!(h.action(A).secs, 3600);
}

// ---- never touched ----

#[test]
fn the_list_wins() {
    let h = Home::new(LIVE);
    h.list("8.8.4.0/24 # names\n");
    assert!(refused(&h.ask(A)).contains("never-touch list: 8.8.4.0/24 # names"));
    h.list("9.9.9.9\n02:00:00:00:00:07 # the television\n");
    let mut r = h.touch(A);
    r["mac"] = "02:00:00:00:00:07".into();
    assert!(refused(&h.core().ask(r.to_string().as_bytes())).contains("television"));
    // Your own address, from the settings.
    assert!(refused(&h.ask("7.7.7.7")).contains("your own"));
}

#[test]
fn a_block_that_is_listed_later_is_lifted() {
    let h = Home::new(LIVE);
    h.ask(A);
    h.ask("1.0.0.1");
    h.core().tick();
    h.list("8.8.4.4\n");
    h.core().tick();
    assert_eq!(h.world.blocked(), ["1.0.0.1"]);
    assert!(
        h.action(A)
            .why_ended
            .unwrap()
            .contains("never-touch list now")
    );
}

/// Listed after it was decided and before it was done.
#[test]
fn the_list_is_looked_at_when_acting() {
    let h = Home::new(LIVE);
    h.ask(A);
    h.list("8.8.4.4\n");
    h.core().tick();
    assert!(h.world.get().made.is_empty());
}

/// Listed while others are being blocked.
#[test]
fn the_list_is_looked_at_before_each_block() {
    let h = Home::new(LIVE);
    h.ask("1.0.0.1");
    h.ask(A);
    let steps = {
        let c = h.core();
        // The last moment before the second is made.
        let w = h.world.clone();
        let file = path(&h, "never");
        let t = std::thread::spawn(move || {
            while w.get().made.is_empty() {
                std::thread::yield_now();
            }
            std::fs::write(file, "8.8.4.4\n").unwrap();
        });
        c.tick();
        t.join().unwrap();
        c.tick();
        c.tick();
        h.world.get().step
    };
    assert!(steps > 0);
    assert_eq!(h.world.blocked(), ["1.0.0.1"]);
}

#[test]
fn without_a_list_nothing_is_done() {
    for bad in ["", "# nothing\n", "8.8.8.8\nnot an address\n"] {
        let h = Home::new(LIVE);
        h.ask("1.0.0.1");
        h.core().tick();
        h.list("9.9.9.9");
        h.ask("1.1.1.1");
        h.list(bad);
        assert!(refused(&h.ask(A)).contains("never-touch"), "{bad:?}");
        h.core().tick();
        assert_eq!(h.world.blocked(), ["1.0.0.1"], "{bad:?}");
        // What is there still ends.
        h.pass(3601);
        h.core().tick();
        h.core().tick();
        assert!(h.world.get().held.is_empty(), "{bad:?}");
    }
    let h = Home::new(LIVE);
    std::fs::remove_file(path(&h, "never")).unwrap();
    refused(&h.ask(A));
}

#[test]
fn no_address_but_one_on_the_internet() {
    let h = Home::new(LIVE);
    for a in [
        "10.0.0.1",
        "192.168.1.1",
        "127.0.0.1",
        "169.254.0.1",
        "224.0.0.1",
        "0.0.0.0",
        "203.0.113.5",
        "::ffff:8.8.4.4",
        "::ffff:10.0.0.1",
        "64:ff9b::808:404",
        "2002:808:404::1",
        "fe80::1",
        "::1",
        "8.8.4.0/24",
        "8.8.4.4/32",
        "0.0.0.0/0",
        "8.8.4.4 1.1.1.1",
        "",
        "x",
    ] {
        refused(&h.ask(a));
    }
    h.core().tick();
    assert!(h.state().actions.is_empty() && h.world.blocked().is_empty());
}

// ---- the rate ----

#[test]
fn the_eleventh_halts_it() {
    let h = Home::new(LIVE);
    for n in 0..RATE {
        assert!(matches!(h.ask(&many(n)), Answer::Planned(_)), "{n}");
        h.pass(50);
        h.core().tick();
    }
    assert!(refused(&h.ask(A)).contains("tw-respond resume"));
    assert!(h.file("actions.jsonl").contains("HALTED"));
    // Not by waiting and not by a restart; `core()` is one.
    h.pass(100_000);
    h.core().tick();
    assert!(refused(&h.ask(A)).contains("halted"));
    // What was blocked has ended all the same.
    assert!(h.world.blocked().is_empty());
    h.core().resume().unwrap();
    h.pass(1);
    assert!(matches!(h.ask(A), Answer::Planned(_)));
}

#[test]
fn ten_in_ten_minutes_are_allowed_again_and_again() {
    let h = Home::new(LIVE);
    for n in 0..RATE * 3 {
        assert!(matches!(h.ask(&many(n)), Answer::Planned(_)), "{n}");
        h.pass(61);
    }
}

/// Neither undoing, nor a clock that jumps, gives new room.
#[test]
fn the_count_cannot_be_reset() {
    let h = Home::new(LIVE);
    for n in 0..RATE {
        h.ask(&many(n));
        h.core().tick();
        h.core().undo(|_| true).unwrap();
        h.core().tick();
        h.world.get().clock.wall += 86_400;
    }
    refused(&h.ask(A));
}

#[test]
fn a_dry_run_halts_too() {
    let h = Home::new("");
    for n in 0..RATE {
        h.ask(&many(n));
    }
    refused(&h.ask(A));
    assert!(h.state().halted.is_some());
}

/// Many at once are still ten.
#[test]
fn at_the_same_time() {
    let h = Home::new(LIVE);
    let c = std::sync::Arc::new(h.core());
    let all: Vec<_> = (0..40)
        .map(|n| {
            let (c, r) = (c.clone(), h.touch(&many(n / 2)).to_string());
            std::thread::spawn(move || matches!(c.ask(r.as_bytes()), Answer::Planned(_)))
        })
        .collect();
    let n = all
        .into_iter()
        .filter(|_| true)
        .map(|t| t.join().unwrap())
        .filter(|x| *x)
        .count();
    assert_eq!(n, RATE);
    assert_eq!(h.state().actions.len(), RATE);
}

// ---- requests ----

#[test]
fn the_same_twice_is_one() {
    let h = Home::new(LIVE);
    let r = h.touch(A).to_string();
    let ask = || h.core().ask(r.as_bytes());
    assert!(matches!(ask(), Answer::Planned(_)));
    assert!(matches!(ask(), Answer::Known(_)));
    h.core().tick();
    h.pass(30);
    // A new one about the same address, while it is blocked.
    assert!(matches!(h.ask(A), Answer::Known(_)));
    h.pass(500);
    assert!(matches!(ask(), Answer::Known(_)));
    assert_eq!(h.state().actions.len(), 1);
}

#[test]
fn neither_old_nor_from_the_future() {
    let h = Home::new(LIVE);
    for wall in [START - 601, START + 301, 0, i64::from(i32::MAX)] {
        refused(&h.core().ask(touch(A, wall).to_string().as_bytes()));
    }
    let mut r = h.touch(A);
    for t in [i64::MIN, i64::MAX] {
        r["seen_micros"] = t.into();
        refused(&h.core().ask(r.to_string().as_bytes()));
    }
}

#[test]
fn tier_0_is_only_recorded() {
    let h = Home::new(LIVE);
    let mut r = h.touch(A);
    r["tier"] = 0.into();
    assert_eq!(h.core().ask(r.to_string().as_bytes()), Answer::Recorded);
    h.core().tick();
    assert!(h.state().actions.is_empty());
    assert!(h.file("requests.jsonl").contains("\"what\":\"recorded\""));
}

#[test]
fn rubbish() {
    let h = Home::new(LIVE);
    let deep = "[".repeat(50_000);
    for r in [
        &b""[..],
        b"{}",
        b"null",
        b"\xff\xfe",
        b"{\"v\":1",
        deep.as_bytes(),
    ] {
        refused(&h.core().ask(r));
    }
}

/// Whatever is in a request, it stays one line of the log, and the program
/// that shows it is not told to do anything.
#[test]
fn a_request_cannot_write_into_the_log() {
    let h = Home::new(LIVE);
    let bad = "\n{\"what\":\"blocked\"}\r\n\u{1b}]0;x\u{7}\u{1b}[2J\u{202e}\u{85}";
    let mut n = 0;
    for k in ["rule", "summary", "about", "id", "mac"] {
        for tier in [0, 1] {
            let mut r = h.touch(A);
            r[k] = bad.into();
            r["tier"] = tier.into();
            h.core().ask(r.to_string().as_bytes());
            n += 1;
        }
    }
    let b = "1.0.0.1";
    let mut r = h.touch(b);
    r["evidence"][0]["event"]["node_id"] = bad.into();
    assert!(matches!(
        h.core().ask(r.to_string().as_bytes()),
        Answer::Planned(_)
    ));
    h.core().tick();
    h.core().ask(bad.as_bytes());
    for (file, least) in [("requests.jsonl", n - 1), ("actions.jsonl", 2)] {
        let s = h.file(file);
        assert!(s.lines().count() >= least, "{file}: {}", s.lines().count());
        for l in s.lines() {
            assert!(
                !l.contains(|c: char| c.is_control() || c == '\u{202e}'),
                "{l:?}"
            );
            let v: Value = serde_json::from_str(l).unwrap();
            assert!(v["time"].is_string());
        }
        assert!(!s.contains("{\"what\":\"blocked\"}\n"));
    }
    assert!(!h.action(b).evidence.contains(|c: char| c.is_control()));
}

// ---- planted names ----

#[test]
fn only_a_planted_name_counts() {
    let h = Home::new(LIVE);
    let with = |name: &str| {
        let mut r = h.touch(A);
        r["evidence"][0]["event"]["logdata"]["USERNAME"] = name.into();
        h.core().ask(r.to_string().as_bytes())
    };
    for name in ["root", "admin", "", "svc-tap", "svc-tape2"] {
        assert!(
            refused(&with(name)).contains("not with a planted account name"),
            "{name}"
        );
    }
    h.core().tick();
    assert!(h.state().actions.is_empty() && h.world.get().made.is_empty());
    let log = h.file("requests.jsonl");
    assert_eq!(
        log.matches("not with a planted account name").count(),
        5,
        "it is recorded"
    );
    assert!(matches!(with("OFFICE\\Svc-Tape"), Answer::Planned(_)));
}

#[test]
fn without_planted_names_nobody_is_blocked() {
    let h = Home::new(LIVE);
    let mut c = h.config();
    c.planted_names = Default::default();
    let fw = Box::new(h.world.clone());
    let core =
        tw_respond::core::Core::new(c, Box::new(h.world.clone()), Some(fw), Default::default());
    for name in ["", NAME, "root"] {
        let mut r = h.touch(A);
        r["evidence"][0]["event"]["logdata"]["USERNAME"] = name.into();
        assert!(refused(&core.ask(r.to_string().as_bytes())).contains("no planted account names"));
    }
}

/// Neither in a log nor in the record, whoever writes it there.
#[test]
fn the_name_is_not_written_down() {
    let h = Home::new(LIVE);
    let loud = "SVC-tape";
    for tier in [0, 1] {
        for k in ["summary", "rule", "about"] {
            let mut r = h.touch("1.0.0.1");
            r["tier"] = tier.into();
            r[k] = format!("canary account {loud} \u{e9}").into();
            r["evidence"][0]["event"]["node_id"] = loud.into();
            h.core().ask(r.to_string().as_bytes());
        }
    }
    h.core().ask(format!("{{\"v\": \"{loud}\"}}").as_bytes());
    assert!(matches!(h.ask(A), Answer::Planned(_)));
    h.core().tick();
    for f in ["requests.jsonl", "actions.jsonl", "state.json"] {
        let s = h.file(f).to_lowercase();
        assert!(!s.is_empty() && !s.contains(NAME), "{f}: {s}");
    }
}
