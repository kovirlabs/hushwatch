//! The most memory that the lists of known bad marks take while all of them are replaced at
//! once: the old and the new ones are there together. The lists are as large as the limits
//! allow, once with the limits of today and once with those before 2026-12-27. Everything is
//! made up. Needs Linux.
//!
//! `cargo run --release -p hushwatch-engine --example lists_memory -- MACHINE`

use hushwatch_engine::lists::{Book, Settings, Site};
use serde_json::{Value, json};
use std::fmt::Write as _;
use std::io::{BufRead, BufReader, Write as _};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Instant;
use tw_marks::{Format, List, Store, Verdict};

/// 2026-12-27 12:00 UTC in microseconds.
const NOW: i64 = 1_798_372_800_000_000;
const FEEDS: usize = 3;

/// How large one list is, and which limits are set for it.
#[derive(Clone, Copy)]
struct Case {
    name: &'static str,
    /// Of one list.
    marks: usize,
    bytes: usize,
    before: bool,
    /// Times that all lists are replaced.
    changes: usize,
}

fn cases() -> [Case; 2] {
    let s = tw_marks::Settings::default();
    // Three lists that together are just below the limits for all.
    let (marks, bytes) = (
        s.max_all_marks / FEEDS - 100,
        s.max_all_bytes / FEEDS - 1000,
    );
    let one = |name, marks, bytes, before| Case {
        name,
        marks,
        bytes,
        before,
        changes: if before { 3 } else { 20 },
    };
    [
        one("limits_of_today_all_used_up", marks, bytes, false),
        one(
            "limits_before_three_lists_of_1000000_marks",
            1_000_000,
            53_000_000,
            true,
        ),
    ]
}

fn run(c: &str, args: &[&str]) -> String {
    let o = Command::new(c).args(args).output();
    let o = o.map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string());
    o.unwrap_or_default()
}

/// A line of /proc/self/status, in MB.
fn memory(what: &str) -> f64 {
    let s = std::fs::read_to_string("/proc/self/status").expect("Linux");
    let l = s.lines().find_map(|l| l.strip_prefix(what));
    let l = l.and_then(|l| l.trim().strip_suffix("kB"));
    let k: f64 = l.and_then(|k| k.trim().parse().ok()).expect("a number");
    (k * 1024.0 / 1e5).round() / 10.0
}

fn settings(dir: &Path, before: bool) -> Settings {
    let feeds = (0..FEEDS).map(|i| List {
        name: format!("made-up-{i}"),
        format: Format::Urls,
    });
    let mut s = Settings {
        enabled: true,
        dir: dir.join("lists"),
        feeds: feeds.collect(),
        ..Settings::default()
    };
    s.marks.never_networks = vec![];
    if before {
        s.marks.max_bytes = 128 << 20;
        s.marks.max_marks = 2_000_000;
        s.marks.max_all_bytes = FEEDS * (128 << 20);
        s.marks.max_all_marks = FEEDS * 2_000_000;
    }
    s
}

/// Links, each of which is two marks: itself and its host. As long as makes `bytes` in all.
fn list(c: Case, list: usize, change: usize) -> String {
    let n = c.marks / 2;
    let long = c.bytes / n;
    let mut s = String::with_capacity(c.bytes + 100);
    for i in 0..n {
        let start = s.len();
        let _ = write!(s, "http://h{i}-{list}-{change}.example/");
        let fill = long.saturating_sub(s.len() - start + 1);
        let _ = writeln!(s, "{:a<fill$}", "");
    }
    s
}

/// The owner's own list, as long as it may be.
fn own(change: usize) -> String {
    let one = |i: usize| {
        json!({"mark": format!("own{i}-{change}.example"), "under": false, "by": "b".repeat(300),
            "at": NOW / 1_000_000, "why": "w".repeat(300), "until": null})
    };
    let all: Vec<Value> = (0..10_000).map(one).collect();
    serde_json::to_string_pretty(&all).expect("numbers and words")
}

/// The engine's part, in a program of its own, so that nothing else is in its memory.
fn reader(dir: &Path, before: bool) {
    let site = Site {
        internal: vec!["10.0.0.0/8".parse().expect("a network")],
        ..Site::default()
    };
    let empty = memory("VmRSS:");
    let book = Book::open(
        &dir.join("state"),
        settings(dir, before),
        site,
        NOW,
        Instant::now(),
    );
    let book = book.expect("a book");
    let marks = || {
        let s = book.status(NOW);
        let all = s["lists"].as_array().expect("lists").clone();
        let of = |l: &Value| l["list"]["report"]["marks"].as_u64().unwrap_or(0);
        let good = all
            .iter()
            .all(|l| l["state"] == "good" || l["state"] == "clock_wrong");
        assert!(good, "{s}");
        all.iter().map(of).sum::<u64>()
    };
    println!(
        "{}",
        json!({"program_alone_mb": empty, "with_the_lists_mb": memory("VmRSS:"),
            "peak_at_the_start_mb": memory("VmHWM:"), "marks_in_all": marks()})
    );
    for line in std::io::stdin().lock().lines() {
        let now: i64 = line.expect("a line").parse().expect("a time");
        // Begins the peak again at what is in use now.
        std::fs::write("/proc/self/clear_refs", "5").expect("Linux");
        let t = Instant::now();
        book.refresh(now, t);
        let took = t.elapsed().as_secs_f64();
        println!(
            "{}",
            json!({"peak_mb": memory("VmHWM:"), "after_mb": memory("VmRSS:"),
                "seconds": (took * 100.0).round() / 100.0, "marks_in_all": marks()})
        );
    }
}

fn measure(c: Case) -> Value {
    // In memory if possible, so that a busy disk does not hold it up. It does not count for a
    // program that only reads it.
    let dir = tempfile::tempdir_in("/dev/shm").or_else(|_| tempfile::tempdir());
    let dir = dir.expect("a folder");
    let set = settings(dir.path(), c.before);
    let marks = tw_marks::Settings {
        lists: set.feeds.clone(),
        ..set.marks.clone()
    };
    let store = Store::open(&set.dir, marks).expect("a store");
    let mine = dir.path().join("state").join("lists");
    std::fs::create_dir_all(&mine).expect("a folder");
    let write = |change: usize| {
        let mut bytes = 0;
        for (i, l) in set.feeds.iter().enumerate() {
            let s = list(c, i, change);
            bytes += s.len();
            let at = NOW - 60_000_000 + change as i64;
            let o = store
                .offer(&l.name, s.as_bytes(), at, true)
                .expect("a disk");
            assert_eq!(o.verdict, Verdict::Taken, "{o:?}");
        }
        std::fs::write(mine.join("local.json"), own(change)).expect("a disk");
        bytes
    };
    let bytes = write(0);
    let me = std::env::current_exe().expect("a name");
    let mut child = Command::new(me)
        .args(["--reader", if c.before { "before" } else { "today" }])
        .arg(dir.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("a program");
    let mut out = BufReader::new(child.stdout.take().expect("a pipe")).lines();
    let mut answer = || -> Value {
        let l = out.next().expect("an answer").expect("a line");
        serde_json::from_str(&l).expect("json")
    };
    let start = answer();
    let mut to = child.stdin.take().expect("a pipe");
    let changes: Vec<Value> = (1..=c.changes)
        .map(|n| {
            write(n);
            writeln!(to, "{NOW}").expect("a reader");
            answer()
        })
        .collect();
    drop(to);
    assert!(child.wait().expect("an end").success());
    json!({"case": c.name, "bytes_of_all_lists": bytes, "start": start, "all_replaced": changes})
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if let [_, limits, dir] = &args[..] {
        return reader(Path::new(dir), limits == "before");
    }
    let machine = args.first().map_or("MACHINE", |m| m);
    let s = tw_marks::Settings::default();
    let v = json!({
        "what": "memory of the engine's lists of known bad marks while three lists and the owner's own are all replaced at once",
        "machine": machine,
        "os": run("uname", &["-srm"]),
        "rust": run("rustc", &["--version"]),
        "command": "cargo run --release -p hushwatch-engine --example lists_memory -- MACHINE",
        "limits_of_today": {"max_bytes": s.max_bytes, "max_marks": s.max_marks,
            "max_all_bytes": s.max_all_bytes, "max_all_marks": s.max_all_marks},
        "mb": "1,000,000 bytes, of the whole program: only the lists are in it, not the rest of the engine",
        "cases": cases().map(measure),
    });
    println!("{}", serde_json::to_string_pretty(&v).expect("numbers"));
}
