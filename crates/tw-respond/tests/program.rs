//! The real program with its real socket, disk and HTTP, killed with
//! `kill -9`; against stand-ins for CrowdSec and UniFi.

mod common;

use common::server::*;
use common::{folder, touch};
use serde_json::Value;
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

const A: &str = "8.8.4.4";
const B: &str = "1.0.0.1";

struct Set {
    dir: tempfile::TempDir,
    stand: Stand,
    child: Option<Child>,
    unifi: bool,
}

impl Drop for Set {
    fn drop(&mut self) {
        self.end();
    }
}

impl Set {
    fn new(unifi: bool, settings: &str) -> Set {
        let dir = folder();
        let stand = Stand::default();
        let url = if unifi {
            stand.unifi()
        } else {
            stand.crowdsec()
        };
        let d = dir.path().display().to_string();
        std::fs::create_dir(dir.path().join("state")).unwrap();
        std::fs::write(dir.path().join("never"), "9.9.9.9\n").unwrap();
        std::fs::write(dir.path().join("password"), "secret\n").unwrap();
        let fw = if unifi {
            format!(
                "[unifi]\nurl = '{url}/proxy/network/integration'\nsite = '{SITE}'\nlist = '{LIST}'\npolicy = '{POLICY}'\nkey_file = '{d}/password'\nlive = true\n"
            )
        } else {
            format!(
                "[crowdsec]\nurl = '{url}'\nmachine = 'tw-respond'\npassword_file = '{d}/password'\nlive = true\n"
            )
        };
        let base = format!(
            "state = '{d}/state'\nsocket = '{d}/socket'\nnever_touch = '{d}/never'\nown_public = ['7.7.7.7']\nplanted_names = ['svc-tape']\n"
        );
        std::fs::write(dir.path().join("config"), format!("{settings}{base}{fw}")).unwrap();
        for f in ["config", "never", "password"] {
            let mode = std::os::unix::fs::PermissionsExt::from_mode(0o600);
            std::fs::set_permissions(dir.path().join(f), mode).unwrap();
        }
        Set {
            dir,
            stand,
            child: None,
            unifi,
        }
    }

    fn command(&self, words: &[&str]) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_tw-respond"));
        c.args(words)
            .arg("--config")
            .arg(self.dir.path().join("config"));
        c
    }

    fn start(&mut self) {
        self.end();
        let mut c = self.command(&["run"]);
        // Nothing in the environment changes a setting.
        c.envs([
            ("mode", "live"),
            ("MODE", "live"),
            ("TW_RESPOND_MODE", "live"),
            ("HUSHWATCH_RESPOND_LIVE", "1"),
        ]);
        // Nor sends its requests elsewhere.
        c.envs([
            ("http_proxy", "http://127.0.0.1:9"),
            ("ALL_PROXY", "http://127.0.0.1:9"),
        ]);
        let err = std::fs::File::options()
            .append(true)
            .create(true)
            .open(self.dir.path().join("stderr"));
        let child = c
            .stderr(err.unwrap())
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        self.stand.get().pid = Some(child.id());
        self.child = Some(child);
    }

    fn end(&mut self) {
        if let Some(mut c) = self.child.take() {
            let _ = c.kill();
            c.wait().unwrap();
        }
    }

    /// Asks until there is an answer, and starts the program again if it has
    /// died, as Docker would.
    fn ask(&mut self, r: &str) -> Value {
        self.until("an answer", |s| {
            s.revive();
            let mut c = UnixStream::connect(s.dir.path().join("socket")).ok()?;
            c.write_all(format!("{r}\n").as_bytes()).ok()?;
            let mut back = String::new();
            c.read_to_string(&mut back).ok()?;
            serde_json::from_str(&back).ok()
        })
    }

    fn revive(&mut self) {
        let dead = self
            .child
            .as_mut()
            .is_none_or(|c| c.try_wait().unwrap().is_some());
        if dead {
            self.start();
        }
    }

    fn until<T>(&mut self, what: &str, f: impl Fn(&mut Set) -> Option<T>) -> T {
        let began = Instant::now();
        loop {
            if let Some(x) = f(self) {
                return x;
            }
            if began.elapsed() > Duration::from_secs(180) {
                panic!("never came: {what}\n{}", self.said());
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn said(&self) -> String {
        std::fs::read_to_string(self.dir.path().join("stderr")).unwrap_or_default()
    }

    fn blocked(&self) -> Vec<String> {
        if self.unifi {
            let s = self.stand.get();
            let mut v: Vec<String> = s.listed().iter().map(|s| s.to_string()).collect();
            v.retain(|a| a != "192.0.2.1");
            v.sort();
            v
        } else {
            self.stand.blocked()
        }
    }

    fn wait_blocked(&mut self, want: &[&str]) {
        self.until(&format!("blocked are {want:?}"), |s| {
            s.revive();
            (s.blocked() == want).then_some(())
        });
    }

    fn run(&self, words: &[&str]) -> Output {
        self.command(words).output().unwrap()
    }

    /// A command that has to work, and what it said.
    fn good(&self, words: &[&str]) -> String {
        let o = self.run(words);
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&o.stdout),
            String::from_utf8_lossy(&o.stderr)
        );
        assert!(o.status.success(), "{words:?}: {text}\n{}", self.said());
        text
    }

    fn state(&self) -> Value {
        let b = std::fs::read(self.dir.path().join("state/state.json")).unwrap();
        serde_json::from_slice(&b).unwrap()
    }

    fn fine(&self) {
        let s = self.stand.get();
        assert!(s.wrong.is_empty(), "{:?}", s.wrong);
    }
}

fn now() -> i64 {
    jiff::Timestamp::now().as_second()
}

const LIVE: &str = "mode = 'live'\nfirst_secs = 3600\n";

#[test]
fn from_a_request_to_a_block_and_back() {
    for unifi in [false, true] {
        let mut s = Set::new(unifi, LIVE);
        s.start();
        let r = touch(A, now()).to_string();
        assert_eq!(s.ask(&r)["verdict"], "planned");
        s.wait_blocked(&[A]);
        assert_eq!(s.ask(&r)["verdict"], "known");
        assert_eq!(s.ask(&touch(B, now()).to_string())["verdict"], "planned");
        s.wait_blocked(&[B, A]);
        let id = s.state()["actions"][0]["id"].as_str().unwrap().to_string();
        let list = s.until("the list says so", |s| {
            let l = s.good(&["list"]);
            (l.matches("is BLOCKED for another").count() == 2).then_some(l)
        });
        assert!(
            list.contains(&format!("tw-respond undo {id}")) && list.contains("canary-1"),
            "{list}"
        );
        s.good(&["undo", &id]);
        assert_eq!(s.blocked(), [B]);
        assert!(
            !s.run(&["undo", &id]).status.success(),
            "there is nothing to undo any more"
        );
        s.good(&["undo", B]);
        assert!(s.blocked().is_empty());
        s.good(&["health"]);
        s.fine();
        if unifi {
            assert_eq!(
                s.stand.get().listed(),
                ["192.0.2.1"],
                "the list must not be empty"
            );
        }
    }
}

#[test]
fn it_ends_by_itself() {
    for unifi in [false, true] {
        let mut s = Set::new(unifi, "mode = 'live'\nfirst_secs = 4\n");
        s.start();
        s.ask(&touch(A, now()).to_string());
        s.wait_blocked(&[A]);
        s.wait_blocked(&[]);
        s.fine();
    }
}

/// `kill -9` around every change at the firewall.
#[test]
fn killed_while_asking_the_firewall() {
    for unifi in [false, true] {
        let changes = if unifi {
            ["PUT", "PUT"]
        } else {
            ["POST", "DELETE"]
        };
        for when in [Kill::BeforeDoing, Kill::AfterDoing] {
            let mut s = Set::new(unifi, LIVE);
            s.start();
            s.ask(&touch(B, now()).to_string());
            s.wait_blocked(&[B]);
            let r = touch(A, now()).to_string();
            // Signed in by now, so the next POST is the block itself.
            s.stand.get().kill = Some((changes[0], when));
            s.ask(&r);
            s.until("it is killed", |s| {
                (s.stand.get().killed == 1).then_some(())
            });
            s.wait_blocked(&[B, A]);
            s.until("it is noted", |s| {
                s.revive();
                (s.state()["actions"][1]["phase"] == "active").then_some(())
            });
            s.stand.get().kill = Some((changes[1], when));
            let mut c = s.command(&["undo", A]);
            let mut c = c
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap();
            s.until("it is killed again", |s| {
                (s.stand.get().killed == 2).then_some(())
            });
            s.wait_blocked(&[B]);
            c.wait().unwrap();
            s.until("it is over", |s| {
                s.revive();
                (s.state()["actions"][1]["phase"] == "ended").then_some(())
            });
            assert_eq!(s.blocked(), [B]);
            let made = s.stand.get().made.clone();
            assert!(made.values().all(|n| *n == 1), "{unifi} {when:?}: {made:?}");
            s.fine();
        }
    }
}

/// `kill -9` at any moment, over and over.
#[test]
fn killed_at_random() {
    let rounds = std::env::var("ROUNDS")
        .ok()
        .and_then(|n| n.parse().ok())
        .unwrap_or(25_u64);
    for unifi in [false, true] {
        let mut s = Set::new(unifi, "mode = 'live'\nfirst_secs = 3600\n");
        let mut seed = 0x9e37_79b9_u64;
        for round in 0..rounds {
            s.good(&["resume"]);
            s.start();
            let r = touch(&format!("5.5.5.{}", round + 1), now()).to_string();
            let socket = s.dir.path().join("socket");
            let asks = std::thread::spawn(move || {
                for _ in 0..200 {
                    let say = || {
                        let mut c = UnixStream::connect(&socket)?;
                        c.write_all(format!("{r}\n").as_bytes())?;
                        let mut back = String::new();
                        c.read_to_string(&mut back)?;
                        Ok::<_, std::io::Error>(back)
                    };
                    if say().is_ok_and(|b| b.contains("planned") || b.contains("known")) {
                        return true;
                    }
                    std::thread::sleep(Duration::from_millis(2));
                }
                false
            });
            seed = seed
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            std::thread::sleep(Duration::from_millis(seed >> 32 & 0x3f));
            s.end();
            let answered = asks.join().unwrap();
            // Whoever got an answer gets his block, and nobody else does.
            s.start();
            let a = format!("5.5.5.{}", round + 1);
            if answered {
                s.until("what was promised", |s| {
                    s.blocked().contains(&a).then_some(())
                });
            }
            if round % 5 == 4 {
                s.good(&["undo-all"]);
                assert!(s.blocked().is_empty());
            }
        }
        s.start();
        s.good(&["stop"]);
        assert!(s.blocked().is_empty());
        s.until("all is over", |s| {
            let v = s.state();
            v["actions"]
                .as_array()?
                .iter()
                .all(|a| a["phase"] == "ended")
                .then_some(())
        });
        assert!(
            s.stand.get().made.values().all(|n| *n == 1),
            "{:?}",
            s.stand.get().made
        );
        s.fine();
    }
}

#[test]
fn a_token_that_expires_is_replaced() {
    let mut s = Set::new(false, LIVE);
    s.start();
    s.ask(&touch(A, now()).to_string());
    s.wait_blocked(&[A]);
    let mut stand = s.stand.get();
    let before = stand.tokens;
    stand.expired = before;
    drop(stand);
    s.ask(&touch(B, now()).to_string());
    s.wait_blocked(&[B, A]);
    assert!(s.stand.get().tokens > before);
    s.fine();
}

fn signal(c: &Child, what: &str) {
    assert!(
        Command::new("kill")
            .args([what, &c.id().to_string()])
            .status()
            .unwrap()
            .success()
    );
}

/// The program is there and does nothing any more.
#[test]
fn stop_and_undo_while_it_hangs() {
    let mut s = Set::new(false, LIVE);
    s.start();
    s.ask(&touch(A, now()).to_string());
    s.ask(&touch(B, now()).to_string());
    s.wait_blocked(&[B, A]);
    signal(s.child.as_ref().unwrap(), "-STOP");
    let said = s.good(&["undo", A]);
    assert_eq!(s.blocked(), [B]);
    assert!(
        !said.contains("Undone"),
        "the record does not say so: {said}"
    );
    s.good(&["stop"]);
    assert!(s.blocked().is_empty());
    signal(s.child.as_ref().unwrap(), "-CONT");
    let why = s.ask(&touch("1.1.1.1", now()).to_string());
    assert_eq!(why["verdict"], "refused");
    assert!(s.good(&["list"]).contains("STOPPED by hand"));
    s.good(&["resume"]);
    assert_eq!(
        s.ask(&touch("1.1.1.1", now()).to_string())["verdict"],
        "planned"
    );
    s.wait_blocked(&["1.1.1.1"]);
}

/// It hangs at the worst moment, holding the record.
#[test]
fn undo_and_stop_while_the_record_is_held() {
    let mut s = Set::new(false, LIVE);
    s.start();
    s.ask(&touch(A, now()).to_string());
    s.ask(&touch(B, now()).to_string());
    s.wait_blocked(&[B, A]);
    s.until("both are noted", |s| {
        let v = s.state();
        let mut all = v["actions"].as_array()?.iter();
        all.all(|a| a["phase"] == "active").then_some(())
    });
    let held = std::fs::File::open(s.dir.path().join("state/state.lock")).unwrap();
    fs4::FileExt::lock(&held).unwrap();
    let o = s.run(&["undo", A]);
    assert_eq!(s.blocked(), [B]);
    assert!(!o.status.success(), "it has to say that it is not noted");
    s.good(&["stop"]);
    assert!(s.blocked().is_empty());
    drop(held);
    std::thread::sleep(Duration::from_secs(3));
    assert!(s.blocked().is_empty());
}

#[test]
fn a_firewall_that_never_answers() {
    let mut s = Set::new(false, LIVE);
    s.stand.get().hang = true;
    s.start();
    let began = Instant::now();
    // Whoever asks does not wait for it.
    for n in 1..=3 {
        assert_eq!(
            s.ask(&touch(&format!("5.5.5.{n}"), now()).to_string())["verdict"],
            "planned"
        );
    }
    assert!(
        began.elapsed() < Duration::from_secs(5),
        "{:?}",
        began.elapsed()
    );
    s.until("it says so", |s| {
        s.said().contains("cannot do at the firewall").then_some(())
    });
    s.until("health says so", |s| {
        (!s.run(&["health"]).status.success()).then_some(())
    });
    assert!(s.good(&["list"]).contains("TROUBLE"));
    let o = s.run(&["stop"]);
    assert!(!o.status.success(), "it must not say that it is done");
    s.stand.get().hang = false;
    s.good(&["stop"]);
}

/// Breaks something for whoever reads it from now on. What runs has read it.
fn spoil(s: &Set, what: &str) {
    let p = |f: &str| s.dir.path().join(f);
    let settings = std::fs::read_to_string(p("config")).unwrap();
    match what {
        "key" => std::fs::remove_file(p("password")).unwrap(),
        "a word" => std::fs::write(p("config"), format!("typo = 1\n{settings}")).unwrap(),
        "the form" => std::fs::write(p("config"), format!("mode = 'live\n{settings}")).unwrap(),
        _ => unreachable!(),
    }
}

fn both(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned() + &String::from_utf8_lossy(&o.stderr)
}

/// The program that runs has its settings and its key, and lifts what is noted.
#[test]
fn stop_without_the_key() {
    stop_and_the_other_lifts(&["key"]);
}

#[test]
fn stop_with_broken_settings() {
    stop_and_the_other_lifts(&["a word", "the form"]);
}

fn stop_and_the_other_lifts(broken: &[&str]) {
    for unifi in [false, true] {
        for what in broken {
            let mut s = Set::new(unifi, LIVE);
            s.start();
            s.ask(&touch(A, now()).to_string());
            s.wait_blocked(&[A]);
            spoil(&s, what);
            let o = s.run(&["stop"]);
            let said = both(&o);
            assert!(
                s.dir.path().join("state/STOPPED").exists(),
                "{what}: {said}"
            );
            assert!(s.blocked().is_empty(), "{what}: {said}");
            assert!(!o.status.success(), "it did not look itself: {said}");
            assert!(
                said.contains("NOT looked at from here") && said.contains("has lifted"),
                "{said}"
            );
            assert!(!said.contains("none is left"), "{said}");
            assert!(!said.contains(common::NAME), "{said}");
            let r = s.ask(&touch(B, now()).to_string());
            assert_eq!(r["verdict"], "refused", "{what}");
            std::thread::sleep(Duration::from_secs(2));
            assert!(s.blocked().is_empty());
        }
    }
}

/// Nobody is there to lift them, and that has to be said.
#[test]
fn stop_with_broken_settings_and_nothing_runs() {
    for what in ["key", "a word"] {
        let mut s = Set::new(false, LIVE);
        s.start();
        s.ask(&touch(A, now()).to_string());
        s.wait_blocked(&[A]);
        s.end();
        spoil(&s, what);
        let o = s.run(&["stop"]);
        let said = both(&o);
        assert!(!o.status.success() && s.dir.path().join("state/STOPPED").exists());
        assert!(
            said.contains("does not run") && !said.contains("has lifted"),
            "{said}"
        );
        assert!(!said.contains("none is left"), "{said}");
        // The lenient reading is for `stop` alone.
        assert!(!s.run(&["run"]).status.success());
        assert!(!s.run(&["resume"]).status.success());
        assert_eq!(s.blocked(), [A]);
    }
}

#[test]
fn stop_that_cannot_be_noted_says_so() {
    let s = Set::new(false, LIVE);
    for settings in [
        "typo = 1\n",
        "state = '/nowhere'\n",
        "[lab]\nstate = '/tmp'\n",
    ] {
        std::fs::write(s.dir.path().join("config"), settings).unwrap();
        let o = s.run(&["stop"]);
        let said = both(&o);
        assert!(
            !o.status.success() && said.contains("NOTHING WAS STOPPED") && said.contains("by hand"),
            "{said}"
        );
    }
}

/// Settings that no longer name a firewall say nothing about what is blocked.
#[test]
fn stop_after_the_firewall_was_taken_out_of_the_settings() {
    let mut s = Set::new(false, LIVE);
    s.start();
    s.ask(&touch(A, now()).to_string());
    s.wait_blocked(&[A]);
    let p = s.dir.path().join("config");
    let text = std::fs::read_to_string(&p).unwrap();
    let text = text.replace("mode = 'live'", "mode = 'dry-run'");
    std::fs::write(&p, text.split("[crowdsec]").next().unwrap()).unwrap();
    let o = s.run(&["stop"]);
    assert!(s.blocked().is_empty(), "{o:?}");
    assert!(
        !o.status.success() && !both(&o).contains("none is left"),
        "{o:?}"
    );
}

#[test]
fn undo_and_list_without_the_key() {
    for unifi in [false, true] {
        let mut s = Set::new(unifi, LIVE);
        s.start();
        s.ask(&touch(A, now()).to_string());
        s.ask(&touch(B, now()).to_string());
        s.wait_blocked(&[B, A]);
        spoil(&s, "key");
        let list = s.good(&["list"]);
        assert!(list.contains(A) && list.contains("password"), "{list}");
        assert!(s.good(&["undo", A]).contains("Undone: "));
        assert_eq!(s.blocked(), [B]);
        assert!(s.good(&["undo-all"]).contains("Undone: "));
        assert!(s.blocked().is_empty());
        let mut all = s.state()["actions"].as_array().unwrap().clone();
        all.retain(|a| a["phase"] != "ended");
        assert!(all.is_empty(), "{all:?}");
    }
}

/// It is noted, but nobody does it: that is not `Undone`.
#[test]
fn undo_without_the_key_and_nothing_runs() {
    let mut s = Set::new(false, LIVE);
    s.start();
    s.ask(&touch(A, now()).to_string());
    s.wait_blocked(&[A]);
    s.end();
    let key = std::fs::read(s.dir.path().join("password")).unwrap();
    spoil(&s, "key");
    let o = s.run(&["undo-all"]);
    let said = both(&o);
    assert!(!o.status.success() && !said.contains("Undone"), "{said}");
    assert!(
        said.contains("NOT UNDONE YET") && said.contains("does not run"),
        "{said}"
    );
    assert_eq!(s.blocked(), [A]);
    // As soon as it runs again, it does what was noted.
    std::fs::write(s.dir.path().join("password"), key).unwrap();
    s.start();
    s.wait_blocked(&[]);
}

/// CrowdSec on a slow disk: longer than one answer may take.
#[test]
fn undo_waits_for_a_slow_firewall() {
    let mut s = Set::new(false, LIVE);
    s.start();
    s.ask(&touch(A, now()).to_string());
    s.wait_blocked(&[A]);
    s.stand.get().hang = true;
    let undo = s.command(&["undo", A]).stdout(Stdio::piped()).spawn();
    std::thread::sleep(Duration::from_secs(20));
    s.stand.get().hang = false;
    let o = undo.unwrap().wait_with_output().unwrap();
    assert!(o.status.success(), "{o:?}");
    s.wait_blocked(&[]);

    // And if it takes too long for that, it says what happens now.
    s.ask(&touch("5.5.5.5", now()).to_string());
    s.wait_blocked(&["5.5.5.5"]);
    s.stand.get().hang = true;
    let o = s.run(&["undo-all"]);
    let said = String::from_utf8_lossy(&o.stderr).into_owned();
    assert!(
        !o.status.success() && said.contains("NOT UNDONE YET"),
        "{said}"
    );
    s.stand.get().hang = false;
    s.wait_blocked(&[]);
}

#[test]
fn dry_run_sends_nothing() {
    for unifi in [false, true] {
        for settings in ["", "mode = 'off'\n"] {
            let mut s = Set::new(unifi, settings);
            s.start();
            s.ask(&touch(A, now()).to_string());
            std::thread::sleep(Duration::from_secs(3));
            s.start();
            s.good(&["list"]);
            s.run(&["undo-all"]);
            s.good(&["stop"]);
            s.good(&["resume"]);
            assert!(
                s.stand.get().requests.is_empty(),
                "{:?}",
                s.stand.get().requests
            );
        }
    }
}

/// Both settings are needed, and the program says which one is missing.
#[test]
fn live_needs_its_own_setting() {
    for unifi in [false, true] {
        let s = Set::new(unifi, LIVE);
        let p = s.dir.path().join("config");
        let c = std::fs::read_to_string(&p).unwrap();
        std::fs::write(&p, c.replace("live = true", "live = false")).unwrap();
        let o = s.run(&["run"]);
        assert!(!o.status.success());
        let e = String::from_utf8_lossy(&o.stderr).to_string();
        assert!(e.contains("live = true below"), "{e}");
        assert!(s.stand.get().requests.is_empty());
    }
}

#[test]
fn settings_others_can_write_are_refused() {
    use std::os::unix::fs::PermissionsExt;
    let s = Set::new(false, LIVE);
    let p = s.dir.path().join("config");
    std::fs::set_permissions(&p, PermissionsExt::from_mode(0o666)).unwrap();
    assert!(!s.run(&["check"]).status.success());
}

#[test]
fn only_one_at_a_time() {
    let mut s = Set::new(false, LIVE);
    s.start();
    s.ask(&touch(A, now()).to_string());
    let o = s.run(&["run"]);
    assert!(String::from_utf8_lossy(&o.stderr).contains("running already"));
}

/// Somebody at the socket who says nothing, too much or too slowly.
#[test]
fn the_socket_cannot_be_held() {
    let mut s = Set::new(false, LIVE);
    s.start();
    s.ask("{}");
    let p = s.dir.path().join("socket");
    let mut idle: Vec<_> = (0..20)
        .filter_map(|_| UnixStream::connect(&p).ok())
        .collect();
    if let Some(c) = idle.first_mut() {
        let _ = c.write_all(b"{\"v\":");
    }
    let mut big = UnixStream::connect(&p).unwrap();
    let _ = big.write_all(&vec![b'x'; 1 << 20]);
    assert_eq!(s.ask(&touch(A, now()).to_string())["verdict"], "planned");
    s.wait_blocked(&[A]);
}

#[test]
fn crowdsec_decisions_of_others_stay() {
    let mut s = Set::new(false, LIVE);
    let other = |id, origin: &str, scenario: &str| Decision {
        id,
        message: "manual ban".into(),
        origin: origin.into(),
        scenario: scenario.into(),
        address: A.into(),
        until: Instant::now() + Duration::from_secs(3600),
    };
    s.stand.get().decisions = vec![
        other(901, "cscli", "manual"),
        other(902, "cscli", "hushwatch/tw-respond"),
    ];
    s.start();
    s.ask(&touch(A, now()).to_string());
    s.wait_blocked(&[A, A, A]);
    s.good(&["undo", A]);
    s.good(&["stop"]);
    assert_eq!(s.blocked(), [A, A]);
    s.fine();
}

#[test]
fn unifi_with_a_policy_that_is_not_right() {
    type Change = fn(&mut Value);
    let bad: [Change; 6] = [
        |p| p["enabled"] = false.into(),
        |p| p["action"]["type"] = "ALLOW".into(),
        |p| p["source"]["trafficFilter"]["ipAddressFilter"]["matchOpposite"] = true.into(),
        |p| p["source"]["trafficFilter"]["ipAddressFilter"]["trafficMatchingListId"] = SITE.into(),
        |p| p["source"]["trafficFilter"] = Value::Null,
        |p| *p = Value::Null,
    ];
    for f in bad {
        let mut s = Set::new(true, LIVE);
        f(&mut s.stand.get().policy);
        s.start();
        s.ask(&touch(A, now()).to_string());
        s.until("it says so", |s| {
            s.said().contains("UniFi: the policy").then_some(())
        });
        assert!(s.blocked().is_empty());
        assert!(s.stand.get().made.is_empty());
    }
}

/// The list is this program's: what somebody else puts in is taken out, but a
/// network, which it never writes, makes it stop and say so.
#[test]
fn unifi_with_something_else_in_the_list() {
    let mut s = Set::new(true, LIVE);
    s.stand.get().items.push(address("6.6.6.6"));
    s.start();
    s.wait_blocked(&[]);
    s.stand
        .get()
        .items
        .push(serde_json::json!({"type": "SUBNET", "value": "6.6.6.0/24"}));
    s.ask(&touch(A, now()).to_string());
    s.until("it says so", |s| {
        s.said().contains("not a single address").then_some(())
    });
    assert!(!s.blocked().contains(&A.to_string()));
}

#[test]
fn unifi_takes_no_ipv6() {
    let mut s = Set::new(true, LIVE);
    s.start();
    let a = s.ask(&touch("2a00::5", now()).to_string());
    assert_eq!(a["verdict"], "refused");
}

/// It says so at the start, and the name is in nothing it says.
#[test]
fn planted_names_at_the_start() {
    let mut s = Set::new(false, LIVE);
    s.start();
    assert_eq!(s.ask(&touch(A, now()).to_string())["verdict"], "planned");
    s.wait_blocked(&[A]);
    let shown = s.good(&["check"]) + &s.good(&["list", "--all"]) + &s.said();
    assert!(
        shown.contains("Planted account names: 1.") && !shown.contains(common::NAME),
        "{shown}"
    );
    assert!(!shown.contains("NO PLANTED"));
    s.end();
    let p = s.dir.path().join("config");
    let c = std::fs::read_to_string(&p).unwrap();
    std::fs::write(&p, c.replace("planted_names = ['svc-tape']", "")).unwrap();
    s.start();
    assert_eq!(s.ask(&touch(B, now()).to_string())["verdict"], "refused");
    for shown in [s.said(), s.good(&["check"]), s.good(&["list"])] {
        assert!(shown.contains("NO PLANTED ACCOUNT NAMES"), "{shown}");
    }
    assert_eq!(s.blocked(), [A]);
}
