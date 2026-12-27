//! Lists on the disk: what takes the place of the last good one, what does not, and
//! what is left when the program is killed.

mod common;
use common::*;
use serde_json::{Value, json};
use std::process::{Command, Stdio};
use std::time::Duration;
use tw_marks::{Format, Matcher, Refusal, Settings, Store, Verdict, Wanted};

fn set() -> Settings {
    settings(&[("ips", Format::Addresses), ("fox", Format::ThreatfoxCsv)])
}

/// `n` addresses, beginning with number `from`.
fn ips(from: u32, n: u32) -> String {
    let one = |i: u32| format!("198.18.{}.{}\n", i / 256, i % 256);
    let all: String = (from..from + n).map(one).collect();
    format!("# made up\n{all}")
}

fn marks(m: &Matcher, name: &str) -> Option<usize> {
    let s = m.status(NOW);
    s.lists
        .iter()
        .find(|l| l.name == name)
        .map(|l| l.report.marks)
}

fn offer(s: &Store, content: &str, day: i64) -> Verdict {
    s.offer("ips", content.as_bytes(), NOW + day * DAY, false)
        .unwrap()
        .verdict
}

#[test]
fn a_faulty_list_does_not_replace_a_good_one() {
    use Refusal::*;
    let l = store(set());
    let s = &l.store;
    assert_eq!(offer(s, &ips(0, 1000), 0), Verdict::Taken);
    let broken = format!("{}{}", ips(0, 900), "x\n".repeat(101));
    let cases = [
        ("", Format),
        ("<html>\n<body>Too many requests</body>\n", Format),
        ("# nothing today\n", Empty),
        (&ips(0, 1), MuchSmaller),
        (&ips(0, 499), MuchSmaller),
        (&ips(0, 3001), MuchLarger),
        (&broken, Unreadable),
    ];
    for (i, (content, why)) in cases.iter().enumerate() {
        assert_eq!(offer(s, content, 1), Verdict::Refused(*why), "{i}");
        let n = s.note("ips");
        assert_eq!(
            (n.refused, n.why, n.refused_at),
            (i as u64 + 1, Some(*why), Some(NOW + DAY))
        );
        let m = s.load(NOW);
        assert_eq!(marks(&m, "ips"), Some(1000));
        assert_eq!(m.status(NOW).refused["ips"], n);
    }
    // Nobody confirmed the old one in the meantime.
    assert_eq!(s.load(NOW).status(NOW).lists[0].as_of, NOW);
    for content in [ips(500, 500), ips(0, 1500)] {
        assert_eq!(offer(s, &content, 2), Verdict::Taken);
        assert_eq!(s.note("ips").refused, 0);
    }
    assert!(s.load(NOW).status(NOW).refused.is_empty());
}

#[test]
fn the_owner_can_take_it_anyway() {
    let l = store(set());
    offer(&l.store, &ips(0, 1000), 0);
    let anyway = |c: &str| {
        l.store
            .offer("ips", c.as_bytes(), NOW, true)
            .unwrap()
            .verdict
    };
    assert_eq!(anyway("<html>"), Verdict::Refused(Refusal::Format));
    assert_eq!(anyway("<html>\n"), Verdict::Refused(Refusal::Format));
    assert_eq!(anyway(""), Verdict::Refused(Refusal::Format));
    assert_eq!(marks(&l.store.load(NOW), "ips"), Some(1000));
    assert_eq!(anyway(&ips(0, 2)), Verdict::Taken);
    assert_eq!(anyway("# nothing\n"), Verdict::Taken);
    assert_eq!(marks(&l.store.load(NOW), "ips"), Some(0));
}

#[test]
fn small_lists_may_change_and_a_new_one_may_be_empty() {
    let l = store(set());
    assert_eq!(offer(&l.store, "# nothing yet\n", 0), Verdict::Taken);
    assert_eq!(offer(&l.store, &ips(0, 5000), 0), Verdict::Taken);
    let l = store(set());
    assert_eq!(offer(&l.store, &ips(0, 2), 0), Verdict::Taken);
    assert_eq!(offer(&l.store, &ips(0, 100), 0), Verdict::Taken);
    assert_eq!(offer(&l.store, &ips(0, 1), 0), Verdict::Taken);
    assert_eq!(
        offer(&l.store, &ips(0, 101), 0),
        Verdict::Refused(Refusal::MuchLarger)
    );
    // Even the smallest does not vanish without a word.
    assert_eq!(
        offer(&l.store, "# nothing\n", 0),
        Verdict::Refused(Refusal::Empty)
    );
}

#[test]
fn the_limits_of_a_list() {
    let mut s = set();
    s.max_marks = 100;
    s.max_bytes = 10_000;
    let l = store(s);
    assert_eq!(
        offer(&l.store, &ips(0, 101), 0),
        Verdict::Refused(Refusal::TooManyMarks)
    );
    let endless = std::io::repeat(b'1');
    let o = l.store.offer("ips", endless, NOW, true).unwrap();
    assert_eq!(o.verdict, Verdict::Refused(Refusal::TooLarge));
    assert!(l.store.offer("other", "".as_bytes(), NOW, false).is_err());
    assert!(l.store.offer("local", "".as_bytes(), NOW, false).is_err());
}

#[test]
fn the_same_list_again_is_confirmed() {
    let l = store(set());
    let mut m = l.store.load(NOW);
    assert_eq!(m.status(NOW).missing.len(), 2);
    assert_eq!(l.store.refresh(&mut m, NOW), [""; 0]);
    offer(&l.store, &ips(0, 200), 0);
    assert_eq!(l.store.refresh(&mut m, NOW), ["ips"]);
    assert_eq!(l.store.refresh(&mut m, NOW), [""; 0]);
    assert_eq!(offer(&l.store, &ips(0, 200), 5), Verdict::Unchanged);
    assert_eq!(l.store.refresh(&mut m, NOW + 5 * DAY), ["ips"]);
    assert_eq!(
        m.status(NOW)
            .lists
            .iter()
            .find(|l| l.name == "ips")
            .unwrap()
            .as_of,
        NOW + 5 * DAY
    );
}

#[test]
fn a_damaged_file_is_said_and_not_used() {
    let l = store(set());
    offer(&l.store, &ips(0, 200), 0);
    let p = l.dir.path().join("ips.list");
    let good = std::fs::read(&p).unwrap();
    let mut running = l.store.load(NOW);
    let mut wrong = vec![vec![], b"{}\n".to_vec()];
    wrong.extend((1..40).map(|i| good[..good.len() * i / 40].to_vec()));
    for i in [10, 200, good.len() - 2] {
        let mut b = good.clone();
        b[i] ^= 1;
        wrong.push(b);
    }
    for w in &wrong {
        std::fs::write(&p, w).unwrap();
        let m = l.store.load(NOW);
        assert_eq!(marks(&m, "ips"), None);
        assert!(m.status(NOW).missing.contains_key("ips"));
    }
    // Who runs keeps what he has, and says it.
    std::fs::write(&p, &wrong[5]).unwrap();
    l.store.refresh(&mut running, NOW);
    assert_eq!(marks(&running, "ips"), Some(200));
    assert!(running.status(NOW).missing.contains_key("ips"));
    assert_eq!(offer(&l.store, &ips(0, 7), 0), Verdict::Taken);
    l.store.refresh(&mut running, NOW);
    assert_eq!(marks(&running, "ips"), Some(7));
    assert!(!running.status(NOW).missing.contains_key("ips"));
}

#[test]
fn entries_of_the_owner() {
    let mut s = Settings {
        max_local: 3,
        never_names: vec!["shop.example".into()],
        ..Settings::default()
    };
    s.internal = vec!["2a00:1:2::/48".parse().unwrap()];
    let l = store(s);
    let add = |mark, under, until| {
        let w = Wanted {
            mark,
            under,
            by: "me",
            why: "why",
            until,
        };
        l.store.add(w, NOW)
    };
    for (mark, under, says) in [
        ("*.bad.example", false, "wildcards"),
        ("192.168.1.1", false, "private address"),
        ("2a00:1:2::1", false, "private address"),
        ("8.8.8.8:53", false, "reserved address"),
        ("www.google.com", false, "popular name"),
        ("http://www.google.com/x", false, "popular name"),
        ("http://127.0.0.1/x", false, "private address"),
        ("www.shop.example", false, "popular name"),
        ("amazonaws.com", true, "popular name"),
        ("core.windows.net", true, "popular names lie under it"),
        ("co.example", true, ""),
        ("example", true, "not a mark"),
        ("https://bad.example/x", false, "TLS"),
        ("cert:00", false, "not a mark"),
        ("bad.example/x", false, "not a mark"),
        ("45.0.0.0/8", false, "not a mark"),
        (
            "ja4:t13d1516h2_8daaf6152771_02713d6af862",
            true,
            "only a name",
        ),
    ] {
        match add(mark, under, None) {
            Err(e) => assert!(!says.is_empty() && e.contains(says), "{mark}: {e}"),
            Ok(_) => assert_eq!(says, "", "{mark}"),
        }
    }
    let nobody = Wanted {
        mark: "bad.example",
        why: "why",
        ..Wanted::default()
    };
    assert!(l.store.add(nobody, NOW).is_err());
    assert!(add("bad.example", false, Some(T)).is_err());
    assert!(add("bad.example", false, Some(T + 1)).unwrap().1.is_none());
    // The same mark again changes the entry.
    let (new, old) = add("BAD[.]example.", true, None).unwrap();
    assert_eq!((new.under, old.unwrap().until), (true, Some(T + 1)));
    add("c.example", false, None).unwrap();
    assert!(add("d.example", false, None).unwrap_err().contains("full"));
    let names: Vec<_> = l
        .store
        .entries()
        .unwrap()
        .into_iter()
        .map(|e| e.mark)
        .collect();
    assert_eq!(names, ["co.example", "bad.example", "c.example"]);
    assert_eq!(l.store.remove("hxxp://bad.example").unwrap(), None);
    assert_eq!(l.store.remove("Bad[.]example").unwrap().unwrap().by, "me");
    assert_eq!(l.store.remove("bad.example").unwrap(), None);
    assert_eq!(marks(&l.store.load(NOW), "local"), Some(2));
}

/// Written by hand, or allowed under other settings.
#[test]
fn a_local_file_with_mistakes() {
    let l = store(Settings::default());
    let p = l.dir.path().join("local.json");
    let e =
        |mark: &str| format!(r#"{{"mark":"{mark}","by":"me","at":{T},"why":"x","until":null}}"#);
    std::fs::write(
        &p,
        format!("[{},{},{}]", e("bad.example"), e("10.0.0.1"), e("*")),
    )
    .unwrap();
    let m = l.store.load(NOW);
    let r = &m.status(NOW).lists[0].report;
    assert_eq!(
        (r.entries, r.used, r.not_used["no_longer_allowed"]),
        (3, 1, 2)
    );
    // They can be taken off, too.
    assert!(l.store.remove("*").unwrap().is_some());
    // What somebody wrote into it is cleaned before it is shown.
    let odd = e("bad.example")
        .replace("\"x\"", r#""x\u001b[2J""#)
        .replace("me", r"me\u0007");
    std::fs::write(&p, format!("[{odd}]")).unwrap();
    let h = l
        .store
        .load(NOW)
        .look(&ssl("bad.example", true), NOW)
        .remove(0);
    let shown = h.what + h.by.as_deref().unwrap();
    assert!(
        shown.contains('x') && !shown.contains(char::is_control),
        "{shown:?}"
    );
    // Numbers as far out as they go.
    for (at, until) in [(i64::MIN, i64::MIN), (i64::MAX, i64::MAX), (0, i64::MIN)] {
        let e =
            format!(r#"[{{"mark":"bad.example","by":"me","at":{at},"why":"x","until":{until}}}]"#);
        std::fs::write(&p, e).unwrap();
        assert_eq!(l.store.load(NOW).status(NOW).lists[0].report.entries, 1);
        let e = format!(r#"[{{"mark":"45.0.0.1","by":"me","at":{at},"why":"x","until":null}}]"#);
        std::fs::write(&p, e).unwrap();
        assert_eq!(l.store.load(NOW).status(NOW).lists[0].report.entries, 1);
    }
    // What cannot be read is never written over.
    std::fs::write(&p, "[{").unwrap();
    let w = Wanted {
        mark: "bad.example",
        by: "me",
        why: "x",
        ..Wanted::default()
    };
    assert!(l.store.add(w, NOW).is_err() && l.store.remove("bad.example").is_err());
    assert_eq!(std::fs::read(&p).unwrap(), b"[{");
    assert!(l.store.load(NOW).status(NOW).missing.contains_key("local"));
}

#[test]
fn bad_settings() {
    let one = |f: fn(&mut Settings)| {
        let mut s = set();
        f(&mut s);
        s.check().is_err()
    };
    assert!(set().check().is_ok() && Settings::default().check().is_ok());
    assert!(one(|s| s.lists[0].name = "../x".into()));
    assert!(one(|s| s.lists[0].name = "local".into()));
    assert!(one(|s| s.lists[0].name = "fox".into()));
    assert!(one(|s| s.address_days = 0));
    assert!(one(|s| s.local_address_days = 0));
    assert!(one(|s| s.max_line = 1 << 20));
    assert!(one(|s| s.most_share = f64::NAN));
    assert!(one(|s| s.least_share = 2.0));
    let t = "never_names = ['a.example']\n[[lists]]\nname = 'fox'\nformat = 'threatfox-csv'\n[feed]\nja3 = 'off'\n";
    assert!(toml::from_str::<Settings>(t).unwrap().check().is_ok());
    for t in [
        "x = 1",
        "[feed]\nja5 = 'off'",
        "[feed]\nja3 = 'act'",
        "[[lists]]\nname = 'a'\nformat = 'b'",
    ] {
        assert!(toml::from_str::<Settings>(t).is_err(), "{t}");
    }
}

/// The real program, killed while it puts one list in place of another, over and over.
/// Whoever reads finds one of the two, whole, and a reader at the same time does, too.
#[test]
fn killed_while_replacing() {
    let l = store(set());
    let dir = l.dir.path();
    let toml = "never_networks = []\n[[lists]]\nname = 'ips'\nformat = 'addresses'\n";
    std::fs::write(dir.join("set.toml"), toml).unwrap();
    std::fs::write(dir.join("a"), ips(0, 30_000)).unwrap();
    std::fs::write(dir.join("b"), ips(30_000, 25_000)).unwrap();
    offer(&l.store, &ips(0, 30_000), 0);
    let run = |file: &str| {
        let mut c = Command::new(env!("CARGO_BIN_EXE_tw-marks"));
        c.args(["set.toml", ".", "take", "ips", file])
            .current_dir(dir);
        c.stdout(Stdio::null()).spawn().unwrap()
    };
    // How long one takes, to end it at every moment.
    let t = std::time::Instant::now();
    assert!(run("b").wait().unwrap().success());
    let whole = t.elapsed();
    let rounds = std::env::var("ROUNDS")
        .ok()
        .and_then(|r| r.parse().ok())
        .unwrap_or(40);
    let (mut half, mut aimed, mut seen) = (0, 0, [0; 2]);
    let mut m = l.store.load(NOW);
    for i in 0..rounds {
        let mut c = run(if i % 2 == 0 { "a" } else { "b" });
        if i % 4 < 2 {
            std::thread::sleep(whole * (i * 7 % rounds) / rounds);
        } else {
            // At the moment when something is being written, which is short.
            let size = || {
                std::fs::metadata(dir.join("ips.list"))
                    .map(|m| m.len())
                    .ok()
            };
            let before = size();
            while size() == before && !dir.join("ips.list.new").exists() {
                if c.try_wait().unwrap().is_some() {
                    break;
                }
            }
            c.kill().unwrap();
            aimed += 1;
        }
        l.store.refresh(&mut m, NOW);
        assert!(marks(&m, "ips").is_some() && !m.status(NOW).missing.contains_key("ips"));
        c.kill().unwrap();
        c.wait().unwrap();
        half += u32::from(dir.join("ips.list.new").exists());
        let mut now = l.store.load(NOW);
        let n = marks(&now, "ips").expect("a whole list");
        assert!([30_000, 25_000].contains(&n), "{n}");
        let first = now.look(&conn("198.18.0.0", 22, "tcp", DONE), NOW).len();
        let last = now
            .look(&conn("198.18.214.215", 22, "tcp", DONE), NOW)
            .len();
        assert_eq!((first, last), if n == 30_000 { (1, 0) } else { (0, 1) });
        seen[usize::from(n == 25_000)] += 1;
    }
    eprintln!(
        "{rounds} times, {aimed} aimed at the writing, {half} left a new file unfinished; found {seen:?}"
    );
    std::thread::sleep(Duration::from_millis(10));
    assert!(run("a").wait().unwrap().success() && run("b").wait().unwrap().success());
    assert_eq!(marks(&l.store.load(NOW), "ips"), Some(25_000));
}

/// Two at once: none of the entries is lost.
#[test]
fn added_from_several_sides() {
    let l = store(set());
    std::thread::scope(|t| {
        for a in 0..4 {
            let s = &l.store;
            t.spawn(move || {
                for b in 0..5 {
                    let mark = format!("n{a}-{b}.example");
                    let w = Wanted {
                        mark: &mark,
                        by: "me",
                        why: "x",
                        ..Wanted::default()
                    };
                    s.add(w, NOW).unwrap();
                }
            });
        }
    });
    assert_eq!(l.store.entries().unwrap().len(), 20);
}

/// Who has the last good list open reads it to its end while another takes its place.
#[test]
fn the_old_file_is_not_written_over() {
    use std::io::Read;
    let l = store(set());
    offer(&l.store, &ips(0, 200), 0);
    let p = l.dir.path().join("ips.list");
    let before = std::fs::read(&p).unwrap();
    let mut open = std::fs::File::open(&p).unwrap();
    offer(&l.store, &ips(300, 250), 0);
    let mut old = vec![];
    open.read_to_end(&mut old).unwrap();
    assert!(old == before);
    assert!(std::fs::read(&p).unwrap() != before);
}

const FEODO: &str =
    "\"first_seen_utc\",\"dst_ip\",\"dst_port\",\"c2_status\",\"last_online\",\"malware\"\n";

fn feodo(n: u32) -> String {
    let one = |i: u32| {
        format!(
            "\"2026-12-01 10:00:00\",\"198.18.{}.{}\",\"8443\",\"online\",\"2026-12-25\",\"Made Up\"\n",
            i / 256,
            i % 256
        )
    };
    let all: String = (0..n).map(one).collect();
    format!("# made up\n{FEODO}{all}")
}

/// After the takedowns there was nobody left to list. That is no error of the source.
#[test]
fn feodo_tracker_may_become_empty_and_others_not() {
    let l = store(settings(&[
        ("feodo", Format::FeodoCsv),
        ("ssl", Format::SslblAddressCsv),
    ]));
    let s = &l.store;
    let offer = |name, c: &str| s.offer(name, c.as_bytes(), NOW, false).unwrap().verdict;
    assert_eq!(offer("feodo", &feodo(300)), Verdict::Taken);
    // What is no empty list: nothing, a page, one cut in its heading, or full of mistakes.
    for bad in ["", "<html>\n", "# made up\n", &FEODO[..40]] {
        assert_eq!(offer("feodo", bad), Verdict::Refused(Refusal::Format));
    }
    let private = feodo(5).replace("198.18.", "10.0.");
    assert_eq!(offer("feodo", &private), Verdict::Refused(Refusal::Empty));
    assert_eq!(offer("feodo", &feodo(0)), Verdict::Taken);
    let m = s.load(NOW);
    assert!(!m.status(NOW).missing.contains_key("feodo"));
    assert_eq!(marks(&m, "feodo"), Some(0));
    assert_eq!(offer("feodo", &feodo(300)), Verdict::Taken);
    let ssl = "# Firstseen,DstIP,DstPort\n";
    let one = format!("{ssl}2026-12-20 10:00:00,198.18.0.1,8443\n");
    assert_eq!(offer("ssl", &one), Verdict::Taken);
    assert_eq!(offer("ssl", ssl), Verdict::Refused(Refusal::Empty));
}

/// The source says that the last good one is still what it has, so no newer one is refused.
#[test]
fn unchanged_ends_a_refusal() {
    let l = store(set());
    offer(&l.store, &ips(0, 1000), 0);
    offer(&l.store, &ips(0, 1), 1);
    assert_eq!(l.store.note("ips").refused, 1);
    l.store.unchanged("ips", NOW + 2 * DAY).unwrap();
    let n = l.store.note("ips");
    assert_eq!(
        (n.refused, n.why, n.unchanged_at),
        (0, None, Some(NOW + 2 * DAY))
    );
}

/// Whoever can write into the folder must not be able to stop the one who reads it.
#[cfg(unix)]
#[test]
fn pipes_links_and_folders_are_not_read() {
    let l = store(set());
    offer(&l.store, &ips(0, 200), 0);
    let p = |n: &str| l.dir.path().join(n);
    std::fs::rename(p("ips.list"), p("elsewhere")).unwrap();
    std::fs::remove_file(p("ips.note")).unwrap();
    let made = |n: &str| {
        let r = Command::new("mkfifo").arg(p(n)).status();
        assert!(r.unwrap().success());
    };
    let (tx, rx) = std::sync::mpsc::channel();
    let load = || {
        let dir = l.dir.path().to_path_buf();
        let tx = tx.clone();
        std::thread::spawn(move || {
            let s = Store::open(&dir, set()).unwrap();
            let _ = tx.send(s.load(NOW).status(NOW).missing);
        });
        rx.recv_timeout(Duration::from_secs(10)).expect("it waits")
    };
    for n in ["ips.list", "ips.note", "local.json"] {
        made(n);
    }
    let m = load();
    assert!(m.contains_key("ips") && m.contains_key("local"), "{m:?}");
    std::fs::remove_file(p("ips.list")).unwrap();
    std::os::unix::fs::symlink(p("elsewhere"), p("ips.list")).unwrap();
    std::fs::remove_file(p("ips.note")).unwrap();
    std::fs::remove_file(p("local.json")).unwrap();
    std::fs::create_dir(p("local.json")).unwrap();
    let m = load();
    assert_ne!(m["ips"], tw_marks::NEVER_FETCHED);
    assert!(m.contains_key("local"));
    // Nor is anything written through a link that waits under the name of a new file.
    std::fs::remove_file(p("ips.list")).unwrap();
    std::fs::write(p("precious"), "mine").unwrap();
    std::os::unix::fs::symlink(p("precious"), p("ips.list.new")).unwrap();
    assert_eq!(offer(&l.store, &ips(0, 7), 0), Verdict::Taken);
    assert_eq!(std::fs::read(p("precious")).unwrap(), b"mine");
}

/// The lists that are fetched and the owner's own are in two folders, and the first may not
/// even be there.
#[test]
fn two_folders() {
    let d = tempfile::tempdir().unwrap();
    let (feeds, own) = (d.path().join("feeds"), d.path().join("own"));
    let s = Store::reading(&feeds, &own, set()).unwrap();
    let mut m = s.load(NOW);
    assert!(!feeds.exists() && !own.exists());
    assert_eq!(m.status(NOW).missing["ips"], tw_marks::NEVER_FETCHED);
    let w = Wanted {
        mark: "bad.example",
        by: "me",
        why: "x",
        ..Wanted::default()
    };
    s.add(w, NOW).unwrap();
    let writer = Store::open(&feeds, set()).unwrap();
    writer
        .offer("ips", ips(0, 3).as_bytes(), NOW, false)
        .unwrap();
    assert_eq!(s.refresh(&mut m, NOW), ["ips", "local"]);
    assert_eq!(marks(&m, "local"), Some(1));
    assert!(own.join("local.json").exists() && !feeds.join("local.json").exists());
    // What lies in the folder of the fetched ones is not the owner's word.
    std::fs::copy(own.join("local.json"), feeds.join("local.json")).unwrap();
    s.remove("bad.example").unwrap();
    s.refresh(&mut m, NOW);
    assert_eq!(marks(&m, "local"), Some(0));
}

/// Ended between the writing of a good list and of its note, which still tells of one that was
/// refused before. That is over.
#[test]
fn a_refusal_from_before_a_good_list_is_over() {
    let l = store(set());
    offer(&l.store, &ips(0, 200), 0);
    let refuse = || assert!(matches!(offer(&l.store, "<html>", 1), Verdict::Refused(_)));
    refuse();
    refuse();
    assert_eq!(
        l.store.load(NOW + DAY).status(NOW).refused["ips"].refused,
        2
    );
    let note = l.dir.path().join("ips.note");
    let before = std::fs::read(&note).unwrap();
    assert_eq!(offer(&l.store, &ips(0, 210), 2), Verdict::Taken);
    std::fs::write(&note, before).unwrap();
    let t = NOW + 2 * DAY;
    let s = l.store.load(t).status(t);
    assert!(s.refused.is_empty(), "{:?}", s.refused);
    assert_eq!((s.lists[0].as_of, s.lists[0].report.used), (t, 210));
    // A new one counts from one again, and does not make the list look older.
    refuse();
    let s = l.store.load(t).status(t);
    assert_eq!((s.refused["ips"].refused, s.lists[0].as_of), (1, t));
    // Of a list that is damaged or was never there, it is said.
    std::fs::write(l.dir.path().join("ips.list"), "{").unwrap();
    assert_eq!(l.store.load(t).status(t).refused.len(), 1);
    std::fs::remove_file(l.dir.path().join("ips.list")).unwrap();
    std::fs::remove_file(&note).unwrap();
    refuse();
    assert_eq!(l.store.load(t).status(t).refused["ips"].refused, 1);
}

/// The clock was ahead when a list was taken. The first who confirms it puts that right.
#[test]
fn a_date_ahead_of_the_clock_is_not_believed() {
    let l = store(set());
    let e = conn("198.18.0.1", 22, "tcp", DONE);
    offer(&l.store, &ips(0, 200), 300);
    let mut m = l.store.load(NOW);
    let of = |m: &Matcher, now: i64| {
        let s = m.status(now).lists.remove(0);
        (s.as_of, s.age_secs, s.clock_wrong)
    };
    assert_eq!(of(&m, NOW), (NOW, 0, true));
    // It is not read again each time, and ends as if it were from now.
    assert_eq!(l.store.refresh(&mut m, NOW + 1_000_000), [""; 0]);
    assert_eq!(of(&m, NOW + DAY), (NOW, 86_400, true));
    assert_eq!(m.look(&e, NOW + 29 * DAY).len(), 1);
    assert_eq!(m.look(&e, NOW + 30 * DAY).len(), 0);
    // The clock is set, and is still behind that date: the entries did not get older.
    assert_eq!(l.store.refresh(&mut m, NOW + 40 * DAY), ["ips"]);
    assert_eq!(of(&m, NOW + 40 * DAY), (NOW + 40 * DAY, 0, true));
    for again in [false, true] {
        let t = NOW + DAY + i64::from(again);
        match again {
            // The same content, or the word that nothing has changed.
            true => l.store.unchanged("ips", t).unwrap(),
            false => assert_eq!(offer(&l.store, &ips(0, 200), 1), Verdict::Unchanged),
        }
        assert_eq!(l.store.refresh(&mut m, t), ["ips"]);
        assert_eq!(of(&m, t), (t, 0, false));
    }
    // Nor does the wrong date come back on the day when it would be right.
    let m = l.store.load(NOW + 301 * DAY);
    assert_eq!(
        of(&m, NOW + 301 * DAY),
        (NOW + DAY + 1, 300 * 86_400 - 1, false)
    );
    // The clock was ahead at a confirmation, of a list that was taken with the right one.
    l.store.unchanged("ips", NOW + 900 * DAY).unwrap();
    let m = l.store.load(NOW + 2 * DAY);
    assert_eq!(of(&m, NOW + 2 * DAY), (NOW + 2 * DAY, 0, true));
    // A little is what two clocks differ by.
    l.store.unchanged("ips", NOW + tw_marks::AHEAD).unwrap();
    assert!(!of(&l.store.load(NOW), NOW).2 && of(&l.store.load(NOW - 1), NOW).2);
}

/// Each list keeps to its limits, and all together are still too much. What does not fit is not
/// used, is named, and comes in as soon as there is room.
#[test]
fn all_lists_together_have_a_limit() {
    let two = |bytes, marks| {
        let mut s = settings(&[("ips", Format::Addresses), ("more", Format::Addresses)]);
        (s.max_bytes, s.max_all_bytes) = (9_000, bytes);
        (s.max_marks, s.max_all_marks) = (400, marks);
        store(s)
    };
    let take = |l: &common::Lists, name: &str, c: &str| {
        let o = l.store.offer(name, c.as_bytes(), NOW, true).unwrap();
        assert_eq!(o.verdict, Verdict::Taken);
    };
    // Once the marks are too many, and once the bytes, which are about 12 for each.
    for l in [two(20_000, 500), two(9_000, 800)] {
        take(&l, "ips", &ips(0, 100));
        take(&l, "more", &ips(1000, 400));
        let mut m = l.store.load(NOW);
        assert_eq!(
            (marks(&m, "ips"), marks(&m, "more")),
            (Some(100), Some(400))
        );
        // It has grown: the one before stays in use, and the other one is as it was.
        take(&l, "ips", &ips(0, 390));
        assert_eq!(l.store.refresh(&mut m, NOW), [""; 0]);
        assert_eq!(
            (marks(&m, "ips"), marks(&m, "more")),
            (Some(100), Some(400))
        );
        let why = m.status(NOW).missing["ips"].clone();
        assert!(why.starts_with(tw_marks::TOO_LARGE), "{why}");
        assert!(why.contains("max_all_"), "{why}");
        // After a start the first in the settings comes first.
        let fresh = l.store.load(NOW);
        assert_eq!(
            (marks(&fresh, "ips"), marks(&fresh, "more")),
            (Some(390), None)
        );
        assert!(fresh.status(NOW).missing["more"].starts_with(tw_marks::TOO_LARGE));
        // The other one gets smaller, and there is room.
        take(&l, "more", &ips(1000, 20));
        // Seen in one look, although the one that grew comes first.
        l.store.refresh(&mut m, NOW);
        assert_eq!((marks(&m, "ips"), marks(&m, "more")), (Some(390), Some(20)));
        assert!(m.status(NOW).missing.is_empty());
    }
}

/// The first line says less than there is. Whoever writes the file is not believed.
#[test]
fn a_list_that_lies_about_its_marks_does_not_get_past_the_limit() {
    let mut s = settings(&[("ips", Format::Addresses), ("more", Format::Addresses)]);
    (s.max_marks, s.max_all_marks) = (400, 500);
    let l = store(s);
    for n in ["ips", "more"] {
        let c = ips(0, 400);
        l.store.offer(n, c.as_bytes(), NOW, false).unwrap();
        let p = l.dir.path().join(format!("{n}.list"));
        let c = std::fs::read_to_string(&p).unwrap();
        std::fs::write(p, c.replacen("\"marks\":400", "\"marks\":1", 1)).unwrap();
    }
    let m = l.store.load(NOW);
    assert_eq!((marks(&m, "ips"), marks(&m, "more")), (Some(400), None));
    assert!(m.status(NOW).missing["more"].starts_with(tw_marks::TOO_LARGE));
}

/// The own list has a limit in bytes too, and stops growing before nobody can read it.
#[test]
fn the_own_list_does_not_grow_past_what_is_read() {
    let l = store(set());
    let p = l.dir.path().join("local.json");
    let one = |i: usize| {
        json!({"mark": format!("n{i}.example"), "under": false, "by": "b".repeat(290),
            "at": 1, "why": "w".repeat(290), "until": null})
    };
    let all: Vec<Value> = (0..12_500).map(one).collect();
    std::fs::write(&p, serde_json::to_vec_pretty(&all[..9_999]).unwrap()).unwrap();
    let w = Wanted {
        mark: "one-more.example",
        by: "me",
        why: "x",
        ..Wanted::default()
    };
    assert_eq!(marks(&l.store.load(NOW), "local"), Some(9_999));
    l.store.add(w, NOW).unwrap();
    std::fs::write(&p, serde_json::to_vec_pretty(&all).unwrap()).unwrap();
    let m = l.store.load(NOW).status(NOW).missing;
    assert!(m["local"].contains("too large"), "{m:?}");
    // Written without spaces it can be read, and would be longer after a change.
    std::fs::write(&p, serde_json::to_vec(&all).unwrap()).unwrap();
    let mut s = set();
    s.max_local = 20_000;
    let s = Store::open(l.dir.path(), s).unwrap();
    let before = std::fs::read(&p).unwrap();
    assert!(s.add(w, NOW).unwrap_err().contains("full"));
    assert!(std::fs::read(&p).unwrap() == before);
}

/// Lists go from one matcher to another without being copied, and the numbers stay.
#[test]
fn lists_are_handed_over() {
    let l = store(set());
    offer(&l.store, &ips(0, 200), 0);
    let mut loader = l.store.load(NOW);
    let mut running = Matcher::new(set()).unwrap();
    let e = conn("198.18.0.1", 22, "tcp", DONE);
    assert!(running.look(&e, NOW).is_empty());
    let old = running.take(loader.lists());
    assert_eq!(running.look(&e, NOW).len(), 1);
    drop(old);
    offer(&l.store, &ips(100, 200), 0);
    l.store.refresh(&mut loader, NOW);
    assert_eq!(running.look(&e, NOW).len(), 1);
    drop(running.take(loader.lists()));
    assert!(running.look(&e, NOW).is_empty());
    let c = running.status(NOW).counts;
    assert_eq!((c.events, c.hit), (4, 2));
}

/// What the program that fetches remembers for a list: whoever reads finds all or nothing.
#[test]
fn what_is_known_of_the_fetching() {
    use tw_marks::Fetch;
    let l = store(set());
    assert_eq!(l.store.fetch("ips"), None);
    let f = Fetch {
        tried_at: NOW,
        etag: Some("\"a\"".into()),
        problem: Some("the server answered 403".into()),
        ..Fetch::default()
    };
    l.store.write_fetch("ips", &f).unwrap();
    assert_eq!(l.store.fetch("ips"), Some(f));
    assert!(l.store.write_fetch("other", &Fetch::default()).is_err());
    std::fs::write(l.dir.path().join("ips.fetch"), "{").unwrap();
    assert_eq!(l.store.fetch("ips"), None);
    // By this the program knows that what it remembers is about the list that is there.
    assert_eq!(l.store.version("ips"), None);
    offer(&l.store, &ips(0, 7), 0);
    let v = l.store.version("ips").unwrap();
    offer(&l.store, &ips(0, 8), 0);
    assert_ne!(l.store.version("ips"), Some(v));
    let p = l.dir.path().join("ips.list");
    let b = std::fs::read(&p).unwrap();
    std::fs::write(&p, &b[..b.len() - 1]).unwrap();
    assert_eq!(l.store.version("ips"), None);
}

/// The head of a list's file is only what somebody wrote there. A file that says it is
/// longer than any list may be is refused before anything of it is read.
#[test]
fn a_file_that_says_it_is_huge_is_not_read() {
    let l = store(Settings {
        max_bytes: 1 << 20,
        ..set()
    });
    offer(&l.store, &ips(0, 200), 0);
    let mut running = l.store.load(NOW);
    let p = l.dir.path().join("ips.list");
    let good = std::fs::read_to_string(&p).unwrap();
    let head: serde_json::Value = serde_json::from_str(good.lines().next().unwrap()).unwrap();
    for bytes in [(1 << 20) + 1, 1 << 40, u64::MAX - 40, u64::MAX] {
        let mut h = head.clone();
        h["bytes"] = bytes.into();
        let line = format!("{h}\n");
        std::fs::write(&p, &line).unwrap();
        // Holes take no room on the disk, so the file can be as long as it says.
        let long = (line.len() as u64).saturating_add(bytes).min(1 << 41);
        let f = std::fs::File::options().write(true).open(&p).unwrap();
        let sparse = f.set_len(long).is_ok();
        assert!(sparse || bytes > 1 << 20);
        let start = std::time::Instant::now();
        assert_eq!(l.store.version("ips"), None);
        let m = l.store.load(NOW).status(NOW).missing;
        assert!(m["ips"].contains("max_bytes is"), "{bytes}: {m:?}");
        l.store.refresh(&mut running, NOW);
        assert_eq!(marks(&running, "ips"), Some(200));
        assert!(start.elapsed() < Duration::from_secs(5), "it was read");
    }
    // It does not keep a good one out.
    assert_eq!(offer(&l.store, &ips(0, 7), 0), Verdict::Taken);
    assert_eq!(marks(&l.store.load(NOW), "ips"), Some(7));
}

/// The lock is a file of the store's own, or there is none.
#[cfg(unix)]
#[test]
fn a_lock_that_is_no_plain_file_is_refused() {
    let l = store(set());
    let p = |n: &str| l.dir.path().join(n);
    let lock = p("lock");
    let try_it = |what: &str| {
        let (dir, (tx, rx)) = (l.dir.path().to_path_buf(), std::sync::mpsc::channel());
        std::thread::spawn(move || {
            let s = Store::open(&dir, set()).unwrap();
            let w = Wanted {
                mark: "bad.example",
                by: "me",
                why: "x",
                ..Wanted::default()
            };
            let list = s.offer("ips", ips(0, 3).as_bytes(), NOW, false);
            let _ = tx.send([list.is_err(), s.add(w, NOW).is_err()]);
        });
        let r = rx.recv_timeout(Duration::from_secs(10));
        assert_eq!(r.expect("it waits"), [true; 2], "{what}");
    };
    std::os::unix::fs::symlink(p("elsewhere"), &lock).unwrap();
    try_it("a link to nothing");
    assert!(!p("elsewhere").exists(), "a file was made through the link");
    std::fs::write(p("elsewhere"), "mine").unwrap();
    try_it("a link to a file");
    std::fs::remove_file(&lock).unwrap();
    assert!(
        Command::new("mkfifo")
            .arg(&lock)
            .status()
            .unwrap()
            .success()
    );
    try_it("a pipe");
    std::fs::remove_file(&lock).unwrap();
    std::fs::create_dir(&lock).unwrap();
    try_it("a folder");
    std::fs::remove_dir(&lock).unwrap();
    assert_eq!(offer(&l.store, &ips(0, 3), 0), Verdict::Taken);
}
