//! Both ends as processes, with a stand-in for `ssh` that breaks off.
#![cfg(unix)]

use hushwatch_feed::pull::Puller;
use std::fs::File;
use std::io::Write;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::thread::sleep;
use std::time::{Duration, Instant};

const BIN: &str = env!("CARGO_BIN_EXE_hushwatch-feed");

struct Rig {
    _dir: tempfile::TempDir,
    logs: PathBuf,
    spool: PathBuf,
}

fn rig() -> Rig {
    let d = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let (logs, spool) = (d.path().join("logs"), d.path().join("spool"));
    for p in [&logs.join("zeek"), &logs.join("suricata"), &spool] {
        std::fs::create_dir_all(p).unwrap();
    }
    Rig {
        _dir: d,
        logs,
        spool,
    }
}

impl Rig {
    fn zeek(&self, name: &str) -> PathBuf {
        self.logs.join("zeek").join(name)
    }

    fn put(&self, name: &str, text: &str) {
        let mut o = File::options();
        let mut f = o.append(true).create(true).open(self.zeek(name)).unwrap();
        f.write_all(text.as_bytes()).unwrap();
        // Files are told apart by the time they were last changed.
        sleep(Duration::from_millis(20));
    }

    /// One connection of a little over a second.
    fn pull(&self) -> String {
        let logs = ["zeek/conn".to_string()];
        let mut p = Puller::new(&self.spool, &logs, u64::MAX).unwrap();
        let mut c = Command::new("timeout");
        c.args(["-s", "KILL", "3.5", BIN, "serve"]).arg(&self.logs);
        p.connect(&mut c);
        std::fs::read_to_string(self.spool.join("zeek-conn.log")).unwrap()
    }

    fn missed(&self) -> u64 {
        let b = std::fs::read(self.spool.join("feed.json")).unwrap();
        let v: serde_json::Value = serde_json::from_slice(&b).unwrap();
        v["zeek/conn"]["missed"].as_u64().unwrap()
    }
}

#[test]
fn the_first_time_it_begins_with_the_newest_file() {
    let r = rig();
    r.put("conn.2026-01-01-00-00-00.log", "old\n");
    r.put("conn.2026-01-01-01-00-00.log", "older\n");
    r.put("conn.log", "new\n");
    // Not one of ours, whatever they are called.
    r.put("conn-summary.log", "x\n");
    r.put("conn.x.log", "x\n");
    r.put(".shadow.conn.log", "x\n");
    assert_eq!(r.pull(), "new\n");
    assert_eq!(r.missed(), 0);
}

#[test]
fn files_that_were_finished_while_nobody_listened_are_fetched() {
    let r = rig();
    assert_eq!(r.pull(), "");
    r.put("conn.log", "1\n2");
    assert_eq!(r.pull(), "1\n2");
    r.put("conn.log", "\n3\n");
    std::fs::rename(r.zeek("conn.log"), r.zeek("conn.2026-01-01-00-00-00.log")).unwrap();
    // An empty one is no trouble, and neither is one that was cut off.
    r.put("conn.2026-01-01-01-00-00.log", "");
    r.put("conn.2026-01-01-02-00-00.log", "4\n5");
    r.put("conn.log", "6\n");
    assert_eq!(r.pull(), "1\n2\n3\n4\n5\n6\n");
    assert_eq!(r.pull(), "1\n2\n3\n4\n5\n6\n");
    assert_eq!(r.missed(), 0);
}

#[test]
fn a_file_that_is_gone_or_written_anew_is_told() {
    let r = rig();
    r.put("conn.log", "1\n");
    assert_eq!(r.pull(), "1\n");
    // The cleaner has deleted it, and one more that nobody has seen.
    std::fs::remove_file(r.zeek("conn.log")).unwrap();
    r.put("conn.2026-01-01-02-00-00.log", "3\n");
    r.put("conn.log", "4\n");
    assert_eq!(r.pull(), "1\n3\n4\n");
    assert_eq!(r.missed(), 1);
    // Same name, same number, other content, and longer than before.
    std::fs::write(r.zeek("conn.log"), "5 and more\n").unwrap();
    assert_eq!(r.pull(), "1\n3\n4\n5 and more\n");
    assert_eq!(r.missed(), 2);
}

#[test]
fn links_are_not_followed_and_nothing_else_is_served() {
    let r = rig();
    std::fs::write(r.logs.join("secret"), "secret\n").unwrap();
    symlink(r.logs.join("secret"), r.zeek("conn.log")).unwrap();
    assert_eq!(r.pull(), "");
    for ask in [
        r#"{"logs":[{"name":"zeek/../secret","at":null,"since":null}]}"#,
        r#"{"logs":[{"name":"/etc/passwd","at":null,"since":null}]}"#,
        "id",
        "",
    ] {
        let mut c = Command::new(BIN)
            .arg("serve")
            .arg(&r.logs)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let mut to = c.stdin.take().unwrap();
        to.write_all(format!("{ask}\n").as_bytes()).unwrap();
        let o = c.wait_with_output().unwrap();
        assert!(!o.status.success() && o.stdout.is_empty(), "{ask}");
    }
}

#[test]
fn a_pipe_or_folder_in_place_of_a_log_does_not_stop_the_others() {
    let r = rig();
    let pipe = r.zeek("conn.2026-01-01-00-00-00.log");
    let ok = Command::new("mkfifo").arg(&pipe).status().unwrap();
    assert!(ok.success());
    std::fs::create_dir(r.zeek("conn.2026-01-01-01-00-00.log")).unwrap();
    symlink("/etc/passwd", r.zeek("conn.2026-01-01-02-00-00.log")).unwrap();
    r.put("conn.log", "1\n");
    assert_eq!(r.pull(), "1\n");
    // Also when one takes the place of the log itself.
    std::fs::rename(r.zeek("conn.log"), r.zeek("conn.2026-01-01-03-00-00.log")).unwrap();
    std::fs::rename(&pipe, r.zeek("conn.log")).unwrap();
    assert_eq!(r.pull(), "1\n");
    std::fs::remove_file(r.zeek("conn.log")).unwrap();
    r.put("conn.log", "2\n");
    assert_eq!(r.pull(), "1\n2\n");
    assert_eq!(r.missed(), 0);
}

#[test]
fn a_log_that_is_renamed_while_it_is_read_is_read_to_its_end() {
    let r = rig();
    r.put("conn.log", "1\n");
    std::thread::scope(|s| {
        s.spawn(|| {
            sleep(Duration::from_millis(700));
            let mut f = File::options()
                .append(true)
                .open(r.zeek("conn.log"))
                .unwrap();
            let done = r.zeek("conn.2026-01-01-00-00-00.log");
            std::fs::rename(r.zeek("conn.log"), done).unwrap();
            f.write_all(b"2\n").unwrap();
            sleep(Duration::from_millis(300));
            r.put("conn.log", "3\n");
        });
        assert_eq!(r.pull(), "1\n2\n3\n");
    });
}

/// Writes numbered lines as the two tools do, files changing all the time.
fn write_logs(logs: &Path, stop: &AtomicBool) -> [usize; 2] {
    let (zeek, eve) = (logs.join("zeek"), logs.join("suricata"));
    let open = |p: &Path| {
        let mut o = File::options();
        o.append(true).create(true).open(p).unwrap()
    };
    let mut n = [0, 0];
    let mut hour = 0;
    while !stop.load(Relaxed) {
        hour += 1;
        let mut z = open(&zeek.join("conn.log"));
        let mut e = open(&eve.join(format!("eve-2026-01-01-{hour:04}.json")));
        for i in 0..500 {
            // A line may arrive in two parts.
            let line = format!("{{\"n\":{},\"x\":\"{}\"}}\n", n[0], "x".repeat(i * 3));
            let (a, b) = line.split_at(line.len() / 2);
            z.write_all(a.as_bytes()).unwrap();
            if i % 10 == 0 {
                sleep(Duration::from_millis(20));
            }
            z.write_all(b.as_bytes()).unwrap();
            n[0] += 1;
            e.write_all(format!("{{\"n\":{}}}\n", n[1]).as_bytes())
                .unwrap();
            n[1] += 1;
        }
        let done = format!("conn.2026-01-01-00-{hour:04}.log");
        std::fs::rename(zeek.join("conn.log"), zeek.join(done)).unwrap();
    }
    n
}

fn lines(p: &Path) -> usize {
    let b = std::fs::read(p).unwrap_or_default();
    b.iter().filter(|c| **c == b'\n').count()
}

#[test]
fn every_line_once_though_both_ends_are_killed() {
    let r = rig();
    let bin = r.logs.join("bin");
    std::fs::create_dir(&bin).unwrap();
    // Ends in the middle of whatever it is doing.
    let ssh = format!(
        "#!/bin/bash\n[ -e {0}/calm ] && exec {BIN} serve {0}\n\
         exec timeout -s KILL 0.$((RANDOM % 8 + 1)) {BIN} serve {0}\n",
        r.logs.display()
    );
    std::fs::write(bin.join("ssh"), ssh).unwrap();
    std::fs::set_permissions(bin.join("ssh"), PermissionsExt::from_mode(0o755)).unwrap();
    std::fs::write(r.spool.join("key"), "").unwrap();
    let path = format!("{}:{}", bin.display(), std::env::var("PATH").unwrap());
    let start = || {
        Command::new(BIN)
            .arg("pull")
            .env("PATH", &path)
            .env("HUSHWATCH_FEED_HOST", "sensor.example")
            .env("HUSHWATCH_FEED_KEY", r.spool.join("key"))
            .env("HUSHWATCH_FEED_KNOWN_HOSTS", r.spool.join("key"))
            .env("HUSHWATCH_FEED_LOGS", "zeek/conn suricata/eve")
            .env("HUSHWATCH_FEED_DIR", &r.spool)
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap()
    };
    let logs = r.logs.clone();
    let stop = Arc::new(AtomicBool::new(false));
    let told = stop.clone();
    // From when it has noted both logs, nothing may be missing. Before that it
    // begins with the newest file.
    let mut p = start();
    let noted = || {
        let t = std::fs::read_to_string(r.spool.join("feed.json")).unwrap_or_default();
        t.contains("zeek/conn") && t.contains("suricata/eve")
    };
    let end = Instant::now() + Duration::from_secs(60);
    while !noted() {
        assert!(Instant::now() < end, "the feed notes nothing");
        sleep(Duration::from_millis(20));
    }
    let writer = std::thread::spawn(move || write_logs(&logs, &told));
    for kills in 0..12 {
        sleep(Duration::from_millis(300 + (kills * 377) % 1300));
        p.kill().unwrap();
        p.wait().unwrap();
        p = start();
    }
    stop.store(true, Relaxed);
    let n = writer.join().unwrap();
    let spools = [
        r.spool.join("zeek-conn.log"),
        r.spool.join("suricata-eve.json"),
    ];
    // Then it is left alone to finish. The disk may be slow, so only a minute
    // without anything new counts as stuck.
    std::fs::write(r.logs.join("calm"), "").unwrap();
    let have = || [lines(&spools[0]), lines(&spools[1])];
    let mut last = (have(), Instant::now());
    while (0..2).any(|i| last.0[i] < n[i]) && last.1.elapsed() < Duration::from_secs(60) {
        sleep(Duration::from_millis(200));
        let now = have();
        if now != last.0 {
            last = (now, Instant::now());
        }
    }
    p.kill().unwrap();
    p.wait().unwrap();
    assert!(n[0] > 1000, "{n:?}");
    for (i, s) in spools.iter().enumerate() {
        let text = std::fs::read_to_string(s).unwrap();
        let got: Vec<u64> = text
            .lines()
            .map(|l| serde_json::from_str::<serde_json::Value>(l).unwrap())
            .map(|v| v["n"].as_u64().unwrap())
            .collect();
        let want: Vec<u64> = (0..n[i] as u64).collect();
        let wrong = got.iter().zip(&want).position(|(a, b)| a != b);
        let at = wrong.map(|w| (w, &got[w.saturating_sub(1)..(w + 2).min(got.len())]));
        assert!(
            got == want,
            "{}: {} of {}, first wrong: {at:?}",
            s.display(),
            got.len(),
            n[i]
        );
    }
}
