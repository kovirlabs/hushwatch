//! The script for the red node: what it writes, and above all what it does not.
#![cfg(unix)]

use hushwatch_scorecard::journal::Journal;
use hushwatch_scorecard::kinds;
use hushwatch_scorecard::time::now;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

fn script() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../deploy/red/red-step.sh")
}

fn sh(journal: &Path) -> Command {
    let mut c = Command::new("sh");
    c.arg(script())
        .env("RED_JOURNAL", journal)
        .env_remove("RED_SOURCE");
    c
}

const STEP: [&str; 9] = [
    "run",
    "-l",
    "Scan, fast",
    "-k",
    "port-scan",
    "-s",
    "192.0.2.66",
    "-t",
    "192.0.2.10",
];

fn read(p: &Path) -> (String, Journal) {
    let t = std::fs::read_to_string(p).unwrap_or_default();
    let j = Journal::read(t.as_bytes(), |_| now());
    (t, j)
}

fn err(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into()
}

#[test]
fn a_step_is_written_down_without_its_command() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("j");
    let o = sh(&p)
        .args(STEP)
        .args([
            "--",
            "sh",
            "-c",
            "echo hunter2-out; echo hunter2-err >&2; exit 7",
            "hunter2-arg",
        ])
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(7), "{}", err(&o));
    // What the command prints is for the tester.
    assert_eq!(o.stdout, b"hunter2-out\n");
    let (t, j) = read(&p);
    assert!(
        !t.contains("hunter2") && !t.contains("echo") && !t.contains("sh -c"),
        "{t}"
    );
    assert_eq!(
        (j.steps.len(), j.unusable.len(), j.bad_lines),
        (1, 0, 0),
        "{t}"
    );
    let s = &j.steps[0];
    assert_eq!(
        (s.label.as_str(), s.kind.name, s.exit),
        ("Scan, fast", "port-scan", Some(7))
    );
    assert_eq!(p.metadata().unwrap().permissions().mode() & 0o777, 0o600);
}

#[test]
fn what_is_wrong_is_refused_and_no_command_runs() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("j");
    let ran = d.path().join("ran");
    let touch = ["--", "touch", ran.to_str().unwrap()];
    let with = |i: usize, v: &'static str| {
        let mut s = STEP;
        s[i] = v;
        s
    };
    for a in [
        with(2, "x\n[step]\nlabel = forged"),
        with(2, "x\u{1b}[2J"),
        with(2, ""),
        with(4, "scan"),
        with(6, ""),
        with(8, "192.0.2.10\nexit = 0"),
        with(1, "--password=hunter2"),
    ] {
        let o = sh(&p).args(a).args(touch).output().unwrap();
        assert_eq!(o.status.code(), Some(2), "{a:?}");
        assert!(!err(&o).contains("hunter2"));
    }
    assert_eq!(sh(&p).args(STEP).output().unwrap().status.code(), Some(2));
    assert!(!ran.exists() && !p.exists());
}

#[test]
fn only_programs_are_run_and_as_if_there_were_no_script() {
    for shell in ["dash", "bash"] {
        let with = |p: &Path, cmd: &[&str]| {
            let mut c = Command::new(shell);
            c.arg(script()).args(STEP).arg("--").args(cmd);
            c.env("RED_JOURNAL", p).env("LC_ALL", "C.UTF-8");
            c.output().unwrap_or_else(|e| panic!("{shell}: {e}"))
        };
        // Words of the shell and functions of the script are no programs.
        for (cmd, code) in [
            (&["exit", "3"][..], 127),
            (&["put", "forged"], 127),
            (&["exec", "true"], 127),
            (&["true"], 0),
        ] {
            let d = tempfile::tempdir().unwrap();
            let p = d.path().join("j");
            let o = with(&p, cmd);
            assert_eq!(o.status.code(), Some(code), "{shell} {cmd:?} {}", err(&o));
            let (t, j) = read(&p);
            assert_eq!(
                (j.steps.len(), j.unusable.len(), j.bad_lines),
                (1, 0, 0),
                "{t}"
            );
            assert_eq!(j.steps[0].exit, Some(code.into()));
            assert!(!t.contains("forged"), "{t}");
        }
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("j");
        let mask = || {
            let o = Command::new("sh").args(["-c", "umask"]).output().unwrap();
            String::from_utf8(o.stdout).unwrap()
        };
        let o = with(&p, &["sh", "-c", "umask; echo \"$LC_ALL\""]);
        assert_eq!(String::from_utf8(o.stdout).unwrap(), mask() + "C.UTF-8\n");
        let mut c = Command::new(shell);
        c.arg(script())
            .args(STEP)
            .args(["--", "sh", "-c", "echo ${LC_ALL-none}"]);
        let o = c
            .env("RED_JOURNAL", &p)
            .env_remove("LC_ALL")
            .output()
            .unwrap();
        assert_eq!(o.stdout, b"none\n");
    }
}

#[test]
fn addresses_are_looked_at_before_the_command_runs() {
    let d = tempfile::tempdir().unwrap();
    for shell in ["dash", "bash"] {
        let run = |source: &str, mac: &str| {
            let p = d.path().join("j");
            let _ = std::fs::remove_file(&p);
            let mut s = STEP;
            s[6] = source;
            let mut c = Command::new(shell);
            c.arg(script()).args(s).args(["-m", mac, "--", "true"]);
            let o = c.env("RED_JOURNAL", &p).output().unwrap();
            let (t, j) = read(&p);
            (o.status.code(), t.is_empty(), j.steps.len(), err(&o))
        };
        for s in [
            "192.0.2.66",
            "192.0.2.66,2001:db8::66",
            "2001:db8:0:0:0:0:0:1",
            "fe80::1, 192.0.2.1",
            "::1",
        ] {
            let r = run(s, "");
            assert_eq!((r.0, r.2), (Some(0), 1), "{shell} {s} {}", r.3);
        }
        for s in [
            "192.0.2.300",
            "192.0.2",
            "192.0.2.1.2",
            "red-node",
            "192.0.2.66/24",
            "192..2.1",
            "2001:db8",
            "2001:db8::1::2",
            "1:2",
            ",",
            "192.0.2.066",
            "192.0.2.",
            "2001:db8::12345",
        ] {
            let r = run(s, "");
            assert_eq!((r.0, r.1), (Some(2), true), "{shell} {s}");
        }
        assert_eq!(run("192.0.2.66", "00:00:5e:00:53:42").2, 1);
        assert_eq!(run("192.0.2.66", "00:00:5e:00:53").0, Some(2));
    }
}

#[test]
fn a_step_that_is_broken_off_is_written_down() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("j");
    // The signal goes to the script itself; the command ends by itself.
    let o = sh(&p)
        .args(STEP)
        .args(["--", "sh", "-c", "kill -INT $PPID; exit 3"])
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(3), "{}", err(&o));
    let (t, j) = read(&p);
    assert_eq!((j.steps.len(), j.unusable.len()), (1, 0), "{t}");
    // Killed, there is only the beginning.
    let o = sh(&p)
        .args(STEP)
        .args(["--", "sh", "-c", "kill -KILL $PPID"])
        .output()
        .unwrap();
    assert_eq!(o.status.code(), None);
    let (t, j) = read(&p);
    assert_eq!((j.steps.len(), j.unusable.len()), (1, 1), "{t}");
}

#[test]
fn the_clocks_are_compared() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("j");
    let ask = |typed: &str, a: &[&str]| {
        let mut c = sh(&p);
        c.arg("clock")
            .args(a)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let mut c = c.spawn().unwrap();
        // It may have ended before reading.
        let _ = c.stdin.take().unwrap().write_all(typed.as_bytes());
        c.wait().unwrap().code()
    };
    assert_eq!(ask("10:00\n", &[]), Some(2));
    assert_eq!(ask("", &[]), Some(2));
    for bad in ["0", "3601", "9999", "x"] {
        assert_eq!(ask("2026-12-27T10:00:00Z\n", &[bad]), Some(2), "{bad}");
    }
    assert!(!p.exists());
    assert_eq!(ask("2026-12-27T10:00:00Z\n", &["5"]), Some(0));
    let (t, j) = read(&p);
    assert_eq!((j.clocks.len(), j.bad_lines), (1, 0), "{t}");
    // A second for each time, and five on both sides.
    assert_eq!(j.clocks[0].to - j.clocks[0].from, 12_000_000);
}

#[test]
fn both_know_the_same_kinds() {
    let t = std::fs::read_to_string(script()).unwrap();
    let list = t
        .split("kinds=\"")
        .nth(1)
        .unwrap()
        .split('"')
        .next()
        .unwrap();
    let mut here: Vec<&str> = kinds::all().iter().map(|k| k.name).collect();
    let mut there: Vec<&str> = list.split_whitespace().collect();
    here.sort();
    there.sort();
    assert_eq!(here, there);
}
