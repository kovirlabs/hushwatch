//! The lock on the folder, while other threads of the same process start
//! programs. A child holds a copy of every open file until its `exec`, and a
//! lock of `flock` lasts as long as any copy is open.
#![cfg(unix)]

use hushwatch_feed::pull::Puller;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};

/// How many of the attempts found the folder locked, though the puller before
/// was gone.
fn refused(starters: usize) -> usize {
    let d = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let logs = ["zeek/conn".to_string()];
    let done = AtomicBool::new(false);
    std::thread::scope(|s| {
        for _ in 0..starters {
            s.spawn(|| {
                while !done.load(Relaxed) {
                    let _ = Command::new("true").status();
                }
            });
        }
        let n = (0..3000)
            .filter(|_| match Puller::new(d.path(), &logs, u64::MAX) {
                Ok(_) => false,
                Err(e) if e.to_string().contains("another hushwatch-feed") => true,
                Err(e) => panic!("{e}"),
            })
            .count();
        done.store(true, Relaxed);
        n
    })
}

#[test]
fn it_holds_while_the_puller_lives() {
    let d = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let new = || Puller::new(d.path(), &["zeek/conn".to_string()], u64::MAX);
    let first = new().unwrap();
    // One that is refused must not take the lock from the one that has it.
    assert!(new().is_err() && new().is_err());
    drop(first);
    assert!(new().is_ok());
}

#[test]
fn it_is_free_as_soon_as_the_puller_is_gone() {
    let (alone, among_others) = (refused(0), refused(8));
    assert_eq!((alone, among_others), (0, 0), "of 3000 each");
}
