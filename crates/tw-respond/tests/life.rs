//! The life of an action, and the end of the program at every step of it.

mod common;

use common::*;
use serde_json::Value;
use tw_respond::clock::Stamp;
use tw_respond::core::Answer;
use tw_respond::state::Phase;

const A: &str = "8.8.4.4";
const B: &str = "1.0.0.1";

#[test]
fn a_block_begins_and_ends_by_itself() {
    let h = Home::new(LIVE);
    assert!(matches!(h.ask(A), Answer::Planned(_)));
    assert!(h.world.blocked().is_empty(), "only the worker acts");
    h.core().tick();
    assert_eq!(h.world.blocked(), [A]);
    assert_eq!(h.phase(A), Phase::Active);
    h.pass(3599);
    h.core().tick();
    assert_eq!(h.world.blocked(), [A]);
    h.pass(2);
    h.core().tick();
    assert!(h.world.blocked().is_empty());
    h.pass(60);
    h.core().tick();
    assert_eq!(h.phase(A), Phase::Ended);
}

/// UniFi does not know when a block is to end.
#[test]
fn it_ends_where_the_firewall_does_not_end_it() {
    let h = Home::new(LIVE);
    h.world.get().simple = true;
    h.ask(A);
    h.core().tick();
    h.pass(3600);
    assert_eq!(h.world.blocked(), [A]);
    h.core().tick();
    assert!(h.world.blocked().is_empty());
    assert_eq!(h.phase(A), Phase::Ended);
}

#[test]
fn a_day_when_it_happens_again() {
    let h = Home::new(LIVE);
    h.ask(A);
    h.core().tick();
    h.pass(4000);
    h.core().tick();
    h.ask(B);
    assert_eq!(h.action(B).secs, 3600);
    h.ask(A);
    h.core().tick();
    assert_eq!(h.action(A).secs, 86_400);
    h.pass(86_399);
    h.core().tick();
    assert_eq!(h.world.blocked(), [A]);
    h.pass(1);
    h.core().tick();
    assert!(h.world.blocked().is_empty());
}

/// Asks, waits for the end, and undoes another; the program may be killed at
/// one step of it, and is started again.
fn story(simple: bool, kill_at: Option<u32>) -> (u32, bool) {
    let h = Home::new(LIVE);
    {
        let mut w = h.world.get();
        w.simple = simple;
        w.kill_at = kill_at;
    }
    let mut dead = false;
    // Each part again after a kill, as the engine asks again without an answer
    // and the owner gives his command again.
    let mut part = |f: &dyn Fn()| {
        if killed(f) {
            assert!(!dead, "killed twice");
            dead = true;
            // Nobody has it on record, or it is on record: never neither.
            killed(f);
        }
    };
    let (a, b) = (h.touch(A).to_string(), h.touch(B).to_string());
    for r in [&a, &b] {
        part(&|| {
            let x = h.core().ask(r.as_bytes());
            assert!(matches!(x, Answer::Planned(_) | Answer::Known(_)), "{x:?}");
        });
    }
    let began = h.world.get().clock.wall;
    for _ in 0..3 {
        part(&|| h.core().tick());
        h.pass(1);
    }
    let mut now = h.world.blocked();
    now.sort();
    assert_eq!(now, [B, A], "a block was lost");
    part(&|| {
        h.core().undo(|x| x.address.to_string() == B).unwrap();
    });
    for _ in 0..3 {
        part(&|| h.core().tick());
        h.pass(1);
    }
    assert_eq!(h.world.blocked(), [A], "undone, but still there");
    while h.world.get().clock.wall < began + 3600 {
        h.pass(97);
        part(&|| h.core().tick());
    }
    for _ in 0..4 {
        h.pass(30);
        part(&|| h.core().tick());
    }
    // By the firewall itself: whatever is there now would last.
    assert!(h.world.get().held.is_empty(), "a block lasts");
    let s = h.state();
    assert_eq!(s.actions.len(), 2, "one request, one action");
    assert!(s.actions.iter().all(|a| a.over()));
    let w = h.world.get();
    assert!(w.made.values().all(|n| *n == 1), "made twice: {:?}", w.made);
    assert_eq!(w.made.len(), 2);
    (w.step, dead)
}

#[test]
fn killed_at_every_step() {
    for simple in [false, true] {
        let (steps, dead) = story(simple, None);
        assert!(!dead && steps > 60, "{steps}");
        let mut n = 0;
        for k in 1..=steps {
            let (_, dead) = story(simple, Some(k));
            n += u32::from(dead);
        }
        assert_eq!(n, steps, "every step was one to die at");
        println!(
            "killed at each of {steps} steps (stores numbers: {})",
            !simple
        );
    }
}

/// The firewall did it, but the answer was lost.
#[test]
fn no_answer_is_not_asked_twice() {
    let h = Home::new(LIVE);
    h.ask(A);
    h.world.get().mute = true;
    h.core().tick();
    assert_eq!(h.phase(A), Phase::Planned);
    h.world.get().mute = false;
    h.pass(5);
    h.core().tick();
    assert_eq!(h.phase(A), Phase::Active);
    assert_eq!(h.world.get().made.values().sum::<u32>(), 1);
}

/// It came through after all, when the same had been asked again.
#[test]
fn two_blocks_of_one_action_become_one() {
    let h = Home::new(LIVE);
    h.ask(A);
    h.core().tick();
    {
        let mut w = h.world.get();
        let mut twin = w.held[0].clone();
        twin.0.handle = "late".into();
        w.held.push(twin);
    }
    h.core().undo(|_| true).unwrap();
    h.core().tick();
    assert!(h.world.blocked().is_empty());
}

#[test]
fn what_nobody_has_on_record_is_lifted() {
    let h = Home::new(LIVE);
    h.ask(A);
    h.core().tick();
    std::fs::remove_file(path(&h, "state.json")).unwrap();
    h.pass(61);
    h.core().tick();
    assert!(h.world.blocked().is_empty());
}

#[test]
fn a_record_that_cannot_be_read_frees_everybody() {
    let h = Home::new(LIVE);
    h.world.get().simple = true;
    h.ask(A);
    h.core().tick();
    std::fs::write(path(&h, "state.json"), "{\"actions\": [").unwrap();
    h.core().tick();
    assert!(h.world.blocked().is_empty());
    assert!(matches!(h.ask(B), Answer::Later(_)));
    h.core().tick();
    assert!(h.world.blocked().is_empty());
    assert!(h.file("actions.jsonl").contains("cannot be read"));
}

// ---- clocks ----

#[test]
fn a_clock_that_jumps_changes_nothing() {
    for jump in [-10 * 365 * 86_400, -7200, 7200, 10 * 365 * 86_400_i64] {
        let h = Home::new(LIVE);
        h.ask(A);
        h.core().tick();
        h.pass(600);
        h.core().tick();
        h.world.get().clock.wall += jump;
        for _ in 0..4 {
            h.pass(61);
            h.core().tick();
        }
        assert_eq!(h.world.blocked(), [A], "gone at once, by {jump}");
        h.pass(3600 - 600 - 244 - 10);
        h.core().tick();
        assert_eq!(h.world.blocked(), [A], "gone too early, by {jump}");
        h.pass(10);
        h.core().tick();
        assert!(h.world.get().held.is_empty(), "still there, by {jump}");
    }
}

/// A machine without a battery for its clock wakes up in the past.
#[test]
fn a_restart_of_the_machine_does_not_begin_anew() {
    let h = Home::new(LIVE);
    h.world.get().simple = true;
    h.ask(A);
    h.core().tick();
    for i in 0..5 {
        h.pass(700);
        h.core().tick();
        h.world.get().clock = Stamp {
            wall: 0,
            boot: format!("again {i}"),
            up: 10,
        };
        h.core().tick();
    }
    h.pass(150);
    h.core().tick();
    assert!(h.world.blocked().is_empty(), "it lasts");
}

// ---- what fails ----

#[test]
fn a_firewall_that_is_away() {
    let h = Home::new(LIVE);
    h.world.get().down = true;
    let c = h.core();
    c.ask(h.touch(A).to_string().as_bytes());
    for _ in 0..100 {
        c.tick();
        h.pass(1);
    }
    assert!(h.world.get().asked < 12, "it was hammered");
    assert!(c.problem().unwrap().contains("away"));
    assert!(
        h.file("actions.jsonl")
            .contains("cannot do at the firewall")
    );
    h.world.get().down = false;
    for _ in 0..40 {
        c.tick();
        h.pass(1);
    }
    assert_eq!(h.world.blocked(), [A]);
    assert!(c.problem().is_none());
    let until = h.world.get().held[0].1;
    assert!(
        until <= START + 3600,
        "the firewall was told the whole time again"
    );
    // For the time that was left, not the whole.
    h.pass(3600 - 140);
    c.tick();
    assert!(h.world.blocked().is_empty());
}

#[test]
fn away_for_so_long_that_it_is_over() {
    let h = Home::new(LIVE);
    h.world.get().down = true;
    h.ask(A);
    h.core().tick();
    h.pass(4000);
    h.world.get().down = false;
    h.core().tick();
    h.core().tick();
    assert_eq!(h.phase(A), Phase::Ended);
    assert!(h.world.get().made.is_empty());
}

#[test]
fn a_full_disk_blocks_nobody_and_frees_all_the_same() {
    let h = Home::new(LIVE);
    h.world.get().simple = true;
    h.ask(A);
    h.core().tick();
    h.world.get().disk_full = true;
    assert!(matches!(h.ask(B), Answer::Later(_)));
    h.core().tick();
    assert_eq!(h.world.blocked(), [A]);
    h.pass(3601);
    h.core().tick();
    assert!(
        h.world.blocked().is_empty(),
        "it has to end without the disk"
    );
    h.world.get().disk_full = false;
    h.pass(61);
    h.core().tick();
    assert_eq!(h.phase(A), Phase::Ended);
}

/// The disk fills up between the plan and the block.
#[test]
fn nothing_is_made_that_cannot_be_recorded() {
    let h = Home::new(LIVE);
    h.ask(A);
    h.pass(400);
    h.world.get().disk_full = true;
    h.core().tick();
    assert!(h.world.blocked().is_empty());
}

// ---- the owner ----

#[test]
fn undo_one_undo_all() {
    let h = Home::new(LIVE);
    for a in [A, B, "1.1.1.1"] {
        h.ask(a);
    }
    h.core().tick();
    let id = h.action(A).id;
    assert_eq!(h.core().undo(|a| a.id == id).unwrap(), [id.as_str()]);
    h.core().tick();
    assert_eq!(h.world.blocked(), [B, "1.1.1.1"]);
    assert_eq!(h.core().undo(|_| true).unwrap().len(), 2);
    h.core().tick();
    assert!(h.world.blocked().is_empty());
    // The engine sees him again; the owner has said no.
    h.pass(60);
    assert!(matches!(h.ask(A), Answer::Refused(_)));
    h.pass(86_400);
    assert!(matches!(h.ask(A), Answer::Planned(_)));
}

#[test]
fn stop_needs_no_other_program() {
    let h = Home::new(LIVE);
    h.ask(A);
    h.core().tick();
    h.ask(B);
    // The running program hangs and holds the record.
    let hangs = std::fs::File::open(path(&h, "state.lock")).unwrap();
    fs4::FileExt::lock(&hangs).unwrap();
    assert_eq!(h.stop(), Some(1));
    assert!(h.world.blocked().is_empty());
    drop(hangs);
    h.core().tick();
    h.core().tick();
    assert!(h.world.blocked().is_empty());
    assert!(matches!(h.ask("1.1.1.1"), Answer::Refused(_)));
    // Also after a restart, and only by hand again.
    h.core().resume().unwrap();
    h.pass(1);
    assert!(matches!(h.ask("1.1.1.1"), Answer::Planned(_)));
    h.core().tick();
    assert_eq!(h.world.blocked(), ["1.1.1.1"]);
}

/// The program hung between looking at the stop and asking the firewall.
#[test]
fn what_comes_after_the_stop_is_lifted() {
    let h = Home::new(LIVE);
    h.ask(A);
    h.core().tick();
    h.stop();
    {
        let mut w = h.world.get();
        let held = tw_respond::firewall::Held {
            id: Some(h.action_id(A)),
            address: A.parse().unwrap(),
            handle: "late".into(),
        };
        let until = w.clock.wall + 3600;
        w.held.push((held, until));
    }
    h.pass(61);
    h.core().tick();
    assert!(h.world.blocked().is_empty());
}

#[test]
fn somebody_else_takes_it_away() {
    let h = Home::new(LIVE);
    h.ask(A);
    h.core().tick();
    h.world.get().held.clear();
    h.pass(61);
    h.core().tick();
    h.core().tick();
    assert!(h.world.blocked().is_empty(), "it is not put back");
    assert_eq!(h.phase(A), Phase::Ended);
}

#[test]
fn every_step_is_written_down() {
    let h = Home::new(LIVE);
    h.ask(A);
    h.core().tick();
    h.pass(3600);
    h.core().tick();
    let log = h.file("actions.jsonl");
    let lines: Vec<Value> = log
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    let whats: Vec<&str> = lines.iter().map(|l| l["what"].as_str().unwrap()).collect();
    assert_eq!(whats, ["planned", "blocked", "to be lifted", "ended"]);
    for l in &lines {
        for k in [
            "time", "action", "address", "rule", "evidence", "until", "undo", "request",
        ] {
            assert!(l[k].is_string(), "{k} is missing in {l}");
        }
    }
    let id = lines[0]["action"].as_str().unwrap();
    assert_eq!(lines[0]["undo"], format!("tw-respond undo {id}"));
}

/// The program that runs may not have seen the stop before the owner goes on.
#[test]
fn what_was_stopped_does_not_come_back_when_it_goes_on() {
    for made in [false, true] {
        let h = Home::new(LIVE);
        h.ask(A);
        if made {
            h.core().tick();
        }
        assert_eq!(h.stop(), Some(usize::from(made)));
        h.core().resume().unwrap();
        for _ in 0..3 {
            h.core().tick();
            h.pass(30);
        }
        assert!(h.world.blocked().is_empty(), "made before: {made}");
        assert_eq!(h.world.get().made.len(), usize::from(made));
        let a = h.action(A);
        assert!(a.over() && a.why_ended.unwrap().contains("stopped by hand"));
    }
}

/// But going on after a halt takes no block away.
#[test]
fn going_on_after_a_halt_leaves_the_blocks() {
    let h = Home::new(LIVE);
    h.ask(A);
    h.core().tick();
    h.core().resume().unwrap();
    h.core().tick();
    assert_eq!(h.world.blocked(), [A]);
}
