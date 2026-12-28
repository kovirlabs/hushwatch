//! What the program does with a source that is slow, broken, hostile, or has nothing new.
//! No test talks to anything but a server of its own on this machine.
#![cfg(unix)]

mod common;

use common::{Server, Stream, end, folder, list, say, serve};
use hushwatch_lists::{Client, Fetcher, LEAST, Outcome, Settings, Source, known};
use std::io::Write;
use std::path::Path;
use std::time::{Duration, Instant};
use tw_marks::{Fetch, Format, Store};

const SECOND: i64 = 1_000_000;
const HOUR: i64 = 3600 * SECOND;
/// 2026-12-02 00:00 UTC.
const NOW: i64 = 1_796_169_600 * SECOND;
const BAD: &str = "198.51.100.7";

struct Home {
    dir: tempfile::TempDir,
    server: Server,
    set: Settings,
}

impl Home {
    fn new(answer: impl Fn(&str, usize, &mut Stream) + Send + Sync + 'static) -> Home {
        let dir = folder();
        let server = serve(dir.path(), answer);
        let set = Settings {
            dir: dir.path().join("lists"),
            sources: vec![Source {
                name: "feodo".into(),
                format: Format::FeodoCsv,
                address: format!("https://{}/list.csv?key=hidden-word", server.at),
            }],
            max_bytes: 100_000,
            patience: Duration::from_secs(3),
            ca_file: server.ca.clone(),
            // The addresses for documentation are among those that no list may name.
            marks: tw_marks::Settings {
                never_networks: vec![],
                ..tw_marks::Settings::default()
            },
            ..Settings::default()
        };
        Home { dir, server, set }
    }

    /// Asks as a program does that was just started.
    fn ask(&self, wall: i64) -> Outcome {
        let mut f = Fetcher::new(self.set.clone()).unwrap();
        let o = f.fetch("feodo", wall, false).unwrap();
        if let Outcome::Failed(e) = &o {
            let note = self.note();
            assert_eq!(note.problem.as_ref(), Some(e));
            for hidden in ["hidden-word", "list.csv", &self.server.at] {
                assert!(!e.contains(hidden), "{e}");
            }
        }
        o
    }

    fn fails(&self, wall: i64) -> String {
        match self.ask(wall) {
            Outcome::Failed(e) => e,
            o => panic!("{o:?}"),
        }
    }

    fn store(&self) -> Store {
        let marks = tw_marks::Settings {
            lists: vec![tw_marks::List {
                name: "feodo".into(),
                format: Format::FeodoCsv,
            }],
            never_networks: vec![],
            ..tw_marks::Settings::default()
        };
        Store::reading(&self.set.dir, self.dir.path(), marks).unwrap()
    }

    fn note(&self) -> Fetch {
        self.store().fetch("feodo").unwrap()
    }

    fn version(&self) -> Option<String> {
        self.store().version("feodo")
    }
}

#[test]
fn a_new_list_is_taken_and_then_only_asked_after() {
    let h = Home::new(|head, _, s| match head.contains("if-none-match: \"one\"") {
        true => say(s, 304, "", ""),
        false => say(
            s,
            200,
            "ETag: \"one\"\r\nLast-Modified: Tue, 01 Dec 2026 00:00:00 GMT\r\n",
            &list(&[BAD]),
        ),
    });
    assert_eq!(h.ask(NOW), Outcome::Taken);
    let first = h.server.last();
    assert!(!first.contains("if-none-match") && !first.contains("if-modified-since"));
    // The program's name and version, and nothing else about who asks.
    let agent = concat!(
        "user-agent: hushwatch-lists/",
        env!("CARGO_PKG_VERSION"),
        "\r\n"
    );
    assert!(first.contains(agent), "{first}");
    let names: Vec<&str> = first
        .lines()
        .skip(1)
        .filter_map(|l| Some(l.split_once(':')?.0))
        .collect();
    for n in &names {
        assert!(
            ["host", "user-agent", "accept", "accept-encoding"].contains(n),
            "{first}"
        );
    }
    assert_eq!(h.ask(NOW + HOUR), Outcome::Unchanged);
    let second = h.server.last();
    assert!(second.contains("if-none-match: \"one\""), "{second}");
    assert!(
        second.contains("if-modified-since: tue, 01 dec 2026"),
        "{second}"
    );
    let f = h.note();
    assert_eq!(
        (f.status, f.good_at, f.failed),
        (Some(304), Some(NOW + HOUR), 0)
    );
    // The store knows it too, or a list that never changes would be called too old.
    let s = h.store().load(NOW + HOUR).status(NOW + HOUR);
    let l = s.lists.iter().find(|l| l.name == "feodo").unwrap();
    assert_eq!(l.age_secs, 0);
}

#[test]
fn a_damaged_list_is_fetched_whole_again() {
    let h = Home::new(|head, _, s| match head.contains("if-none-match") {
        true => say(s, 304, "", ""),
        false => say(s, 200, "ETag: \"one\"\r\n", &list(&[BAD])),
    });
    assert_eq!(h.ask(NOW), Outcome::Taken);
    std::fs::write(h.set.dir.join("feodo.list"), "{").unwrap();
    assert_eq!(h.version(), None);
    assert_eq!(h.ask(NOW + HOUR), Outcome::Taken);
    assert!(h.version().is_some());
}

#[test]
fn nothing_new_without_a_question_for_it_is_an_error() {
    let h = Home::new(|_, _, s| say(s, 304, "", ""));
    assert!(h.fails(NOW).contains("304"));
}

/// Also after a crash, and when the clock was put back.
#[test]
fn it_never_asks_twice_within_five_minutes() {
    let h = Home::new(|_, _, s| say(s, 200, "", &list(&[BAD])));
    let mut f = Fetcher::new(h.set.clone()).unwrap();
    assert!(f.due("feodo", NOW));
    assert_eq!(f.fetch("feodo", NOW, false).unwrap(), Outcome::Taken);
    // The other clock is right even if this one jumps.
    for wall in [NOW, NOW + 10 * HOUR, NOW - 10 * HOUR] {
        assert!(!f.due("feodo", wall));
        assert!(matches!(
            f.fetch("feodo", wall, true).unwrap(),
            Outcome::TooEarly(1..=300)
        ));
    }
    assert!(matches!(h.ask(NOW + 299 * SECOND), Outcome::TooEarly(1)));
    assert_eq!(h.server.asked(), 1);
    let f = Fetcher::new(h.set.clone()).unwrap();
    let least = i64::try_from(LEAST.as_micros()).unwrap();
    // The owner may, the program waits its hour, and up to a quarter more.
    assert!(!f.due("feodo", NOW + least) && !f.due("feodo", NOW + HOUR - SECOND));
    assert!(f.due("feodo", NOW + HOUR + HOUR / 4));
    assert_eq!(h.ask(NOW + least), Outcome::Unchanged);
    let short = Settings {
        every: Duration::from_secs(299),
        ..h.set.clone()
    };
    assert!(Fetcher::new(short).is_err());
}

/// One question while the clock was ten days ahead. When it is right again, it goes on after
/// the usual pause, not after ten days and not at once.
#[test]
fn a_clock_that_was_ahead_does_not_stop_it() {
    let h = Home::new(|_, _, s| say(s, 200, "", &list(&[BAD])));
    assert_eq!(h.ask(NOW + 240 * HOUR), Outcome::Taken);
    // Each time as after a start: nothing but the disk knows of it.
    let due = |wall| Fetcher::new(h.set.clone()).unwrap().due("feodo", wall);
    assert!(!due(NOW));
    assert!(!due(NOW + 5 * 60 * SECOND) && !due(NOW + HOUR - SECOND));
    assert!(due(NOW + HOUR + HOUR / 4));
    assert!(matches!(h.ask(NOW + 299 * SECOND), Outcome::TooEarly(1)));
    assert_eq!(h.ask(NOW + 2 * HOUR), Outcome::Unchanged);
    assert!(h.note().tried_at == NOW + 2 * HOUR && !due(NOW + 2 * HOUR + SECOND));
    assert_eq!(h.server.asked(), 2);
}

/// It is wrong more than once. Each time the pause begins again, and only for that time.
#[test]
fn a_clock_that_is_set_again_and_again() {
    let h = Home::new(|_, _, s| say(s, 200, "", &list(&[BAD])));
    let due = |wall| Fetcher::new(h.set.clone()).unwrap().due("feodo", wall);
    assert_eq!(h.ask(NOW + 240 * HOUR), Outcome::Taken);
    // Still ahead, only less, and then right: what was noted in between is ahead as well.
    assert!(!due(NOW + 100 * HOUR) && !due(NOW));
    assert!(due(NOW + 2 * HOUR));
    assert_eq!(h.ask(NOW + 2 * HOUR), Outcome::Unchanged);
    // Ahead once more. The note of the first time says nothing about this one.
    assert_eq!(h.ask(NOW + 240 * HOUR), Outcome::Unchanged);
    assert!(!due(NOW + 5 * HOUR) && due(NOW + 7 * HOUR));
}

/// A clock that is behind does not make it ask more often than every five minutes.
#[test]
fn a_clock_that_is_behind_does_not_hurry_it() {
    let h = Home::new(|_, _, s| say(s, 200, "", &list(&[BAD])));
    assert_eq!(h.ask(NOW), Outcome::Taken);
    let back = NOW - 1000 * HOUR;
    assert!(matches!(h.ask(back), Outcome::TooEarly(300)));
    assert!(matches!(h.ask(back + 100 * SECOND), Outcome::TooEarly(200)));
    // It is right again: the first note is the one that counts.
    let f = Fetcher::new(h.set.clone()).unwrap();
    assert!(!f.due("feodo", NOW + 60 * SECOND));
    assert!(matches!(h.ask(NOW + 60 * SECOND), Outcome::TooEarly(240)));
    assert_eq!(h.server.asked(), 1);
    // Behind for longer, and somebody asks for it by hand.
    assert_eq!(h.ask(back + 300 * SECOND), Outcome::Unchanged);
}

/// What the source asked for holds, whichever way the clock was wrong.
#[test]
fn a_wait_that_the_source_wants_survives_a_wrong_clock() {
    let more = "Retry-After: 432000\r\n";
    for (status, more, hours) in [(503, more, 120), (429, more, 120), (403, "", 24)] {
        let h = Home::new(move |_, _, s| say(s, status, more, ""));
        let due = |wall| Fetcher::new(h.set.clone()).unwrap().due("feodo", wall);
        // Ahead when it was asked, and right again after.
        h.fails(NOW + 240 * HOUR);
        for later in [0, 1, hours - 1] {
            assert!(!due(NOW + later * HOUR), "{status}: {later}");
        }
        assert!(due(NOW + hours * HOUR * 5 / 4));
        // Behind for a while, and right again: it ends when it would have ended.
        let h = Home::new(move |_, _, s| say(s, status, more, ""));
        let due = |wall| Fetcher::new(h.set.clone()).unwrap().due("feodo", wall);
        h.fails(NOW);
        for wall in [
            NOW - 1000 * HOUR,
            NOW - 999 * HOUR,
            NOW + (hours - 1) * HOUR,
        ] {
            assert!(!due(wall), "{status}");
        }
        assert!(due(NOW + hours * HOUR * 5 / 4));
    }
}

/// The clock was ten days behind while the source asked for five, and is set while the program
/// runs. Its other clock knows better.
#[test]
fn a_clock_that_is_set_forward_does_not_end_a_wait() {
    let h = Home::new(|_, _, s| say(s, 429, "Retry-After: 432000\r\n", ""));
    let mut f = Fetcher::new(h.set.clone()).unwrap();
    assert!(matches!(
        f.fetch("feodo", NOW - 240 * HOUR, false),
        Ok(Outcome::Failed(_))
    ));
    let start = Instant::now();
    let later = |hours: u64| start + Duration::from_secs(hours * 3600);
    assert!(!f.due("feodo", NOW) && !f.due_at("feodo", NOW + 119 * HOUR, later(119)));
    assert!(f.due_at("feodo", NOW + 151 * HOUR, later(151)));
    // Somebody else has asked since then, so what this one knows is over.
    let other = Fetch {
        tried_at: NOW - 2 * HOUR,
        next_at: NOW - HOUR,
        ..Fetch::default()
    };
    h.store().write_fetch("feodo", &other).unwrap();
    // But five minutes are five minutes.
    assert!(!f.due("feodo", NOW) && f.due_at("feodo", NOW, later(1)));
    assert!(Fetcher::new(h.set.clone()).unwrap().due("feodo", NOW));
}

/// The owner asks by hand while the program does, and several programs do.
#[test]
fn many_at_once_ask_once() {
    let h = Home::new(|_, _, s| {
        std::thread::sleep(Duration::from_millis(500));
        say(s, 200, "", &list(&[BAD]))
    });
    let start = std::sync::Barrier::new(8);
    let all: Vec<Outcome> = std::thread::scope(|t| {
        let one = || {
            let mut f = Fetcher::new(h.set.clone()).unwrap();
            start.wait();
            f.fetch("feodo", NOW, false).unwrap()
        };
        let all: Vec<_> = (0..8).map(|_| t.spawn(one)).collect();
        all.into_iter().map(|t| t.join().unwrap()).collect()
    });
    assert_eq!(h.server.asked(), 1, "{all:?}");
    let early = |o: &&Outcome| matches!(o, Outcome::TooEarly(1..=300));
    assert_eq!(all.iter().filter(early).count(), 7, "{all:?}");
    assert!(all.contains(&Outcome::Taken));
}

/// The lock is for the notes. Nobody waits for a source that takes its time.
#[test]
fn nothing_is_locked_while_a_source_answers() {
    let h = Home::new(|_, _, _| std::thread::sleep(Duration::from_secs(20)));
    let set = h.set.clone();
    let asks = std::thread::spawn(move || Fetcher::new(set).unwrap().fetch("feodo", NOW, false));
    let end = Instant::now() + Duration::from_secs(10);
    while h.server.asked() == 0 && Instant::now() < end {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(h.server.asked(), 1);
    let list = list(&[BAD]);
    h.store()
        .offer("feodo", list.as_bytes(), NOW, false)
        .unwrap();
    assert!(!asks.is_finished(), "it had to wait for the answer");
    assert!(matches!(asks.join().unwrap(), Ok(Outcome::Failed(_))));
}

/// Numbers in the note that no clock and no source could have made.
#[test]
fn a_note_without_sense_holds_nothing_up_for_ever() {
    let h = Home::new(|_, _, s| say(s, 200, "", &list(&[BAD])));
    let all = [i64::MIN, i64::MIN + 1, -1, 0, NOW, i64::MAX - 1, i64::MAX];
    for tried_at in all {
        for next_at in all {
            let f = Fetch {
                tried_at,
                next_at,
                ..Fetch::default()
            };
            std::fs::create_dir_all(&h.set.dir).unwrap();
            h.store().write_fetch("feodo", &f).unwrap();
            let f = Fetcher::new(h.set.clone()).unwrap();
            f.due("feodo", NOW);
            assert!(f.due("feodo", NOW + 15 * 24 * HOUR), "{tried_at} {next_at}");
        }
    }
}

/// What is on the disk while it waits for the answer keeps the next one from asking.
#[test]
fn killed_over_an_answer_it_does_not_ask_at_once() {
    let h = Home::new(|_, _, _| std::thread::sleep(Duration::from_secs(20)));
    let set = h.set.clone();
    std::thread::spawn(move || Fetcher::new(set).unwrap().fetch("feodo", NOW, false));
    let end = Instant::now() + Duration::from_secs(10);
    while h.server.asked() == 0 && Instant::now() < end {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(matches!(h.ask(NOW + SECOND), Outcome::TooEarly(_)));
}

#[test]
fn a_source_that_says_no_is_left_alone_and_the_owner_hears_of_it() {
    for (status, more, refused, least) in [
        (401, "", true, 24),
        (403, "", true, 24),
        (410, "", true, 24),
        (429, "", true, 6),
        (429, "Retry-After: 172800\r\n", true, 48),
        (500, "", false, 1),
        (503, "Retry-After: 36000\r\n", false, 10),
        (503, "Retry-After: 99999999999999999999\r\n", false, 1),
        (503, "Retry-After: 18446744073709551615\r\n", false, 7 * 24),
        (404, "", false, 1),
        (206, "", false, 1),
        (204, "", false, 1),
    ] {
        let h = Home::new(move |_, _, s| say(s, status, more, "a page with words"));
        let e = h.fails(NOW);
        assert!(e.contains(&status.to_string()), "{e}");
        assert!(!e.contains("words"), "{e}");
        let f = h.note();
        assert_eq!(
            (f.status, f.refused, f.good_at),
            (Some(status), refused, None)
        );
        let wait = f.next_at - NOW;
        assert!(
            wait >= least * HOUR && wait <= least * HOUR * 5 / 4,
            "{status}{more}: {wait}"
        );
        assert_eq!(h.version(), None);
    }
}

/// `Retry-After` can be a date. It is held against the date of the answer, for the clock here may
/// be wrong; without one, against the clock.
#[test]
fn a_date_until_which_to_wait_counts() {
    const DATE: &str = "Date: Wed, 02 Dec 2026 00:00:00 GMT\r\n";
    for (more, least) in [
        ("Retry-After: Fri, 04 Dec 2026 00:00:00 GMT", 48),
        ("Retry-After: Friday, 04-Dec-26 00:00:00 GMT", 48),
        ("Retry-After: Fri Dec  4 00:00:00 2026", 48),
        ("Retry-After: Thu, 31 Dec 2099 00:00:00 GMT", 7 * 24),
        ("Retry-After: Tue, 01 Dec 2026 00:00:00 GMT", 1),
        ("Retry-After: Fri, 04 Dec 2026 25:00:00 GMT", 1),
        ("Retry-After: soon", 1),
        ("Retry-After: -5", 1),
    ] {
        let h = Home::new(move |_, _, s| say(s, 503, &format!("{DATE}{more}\r\n"), ""));
        h.fails(NOW);
        let wait = h.note().next_at - NOW;
        assert!(
            wait >= least * HOUR && wait <= least * HOUR * 5 / 4,
            "{more}: {wait}"
        );
    }
    let h = Home::new(|_, _, s| {
        let more = "Retry-After: Thu, 31 Dec 2099 00:00:00 GMT\r\n";
        say(s, 503, more, "")
    });
    h.fails(NOW);
    assert_eq!(h.note().next_at - NOW, 7 * 24 * HOUR);
}

#[test]
fn it_asks_more_and_more_seldom_until_it_works_again() {
    let h = Home::new(|_, n, s| match n < 7 {
        true => say(s, 500, "", ""),
        false => say(s, 200, "", &list(&[BAD])),
    });
    let mut wall = NOW;
    for hours in [1, 2, 4, 8, 16, 24, 24] {
        h.fails(wall);
        let wait = h.note().next_at - wall;
        assert!(
            (hours * HOUR..=hours * HOUR * 5 / 4).contains(&wait),
            "{hours}: {wait}"
        );
        wall += wait;
    }
    assert_eq!(h.note().failed, 7);
    assert_eq!(h.ask(wall), Outcome::Taken);
    let f = h.note();
    assert_eq!((f.failed, f.problem), (0, None));
    assert!(f.next_at - wall <= HOUR * 5 / 4);
}

#[test]
fn it_goes_only_to_another_page_of_the_same_host() {
    let to = |to: &'static str| {
        Home::new(move |head, _, s| {
            if head.starts_with("GET /new.csv") {
                return say(s, 200, "", &list(&[BAD]));
            }
            let host = head
                .lines()
                .find_map(|l| l.strip_prefix("host: "))
                .unwrap()
                .trim();
            let port = host.rsplit_once(':').unwrap().1;
            let to = to.replace("HOST", host).replace("PORT", port);
            say(s, 302, &format!("Location: {to}\r\n"), "");
        })
    };
    for good in ["/new.csv", "https://HOST/new.csv"] {
        let h = to(good);
        assert_eq!(h.ask(NOW), Outcome::Taken, "{good}");
        assert_eq!(h.server.asked(), 2);
    }
    for bad in [
        "https://localhost:PORT/new.csv",
        "//localhost:PORT/new.csv",
        "http://HOST/new.csv",
        "https://127.0.0.1:1/new.csv",
        "https://127.0.0.1/new.csv",
        "https://HOST@localhost:PORT/new.csv",
        "file:///etc/passwd",
        "new.csv",
        "",
    ] {
        let h = to(bad);
        let e = h.fails(NOW);
        assert!(e.contains("it sends to"), "{bad}: {e}");
        assert_eq!(h.server.asked(), 1, "{bad}");
        assert_eq!(h.version(), None);
    }
    let h = to("/list.csv");
    assert!(h.fails(NOW).contains("from one page to the next"));
    assert_eq!(h.server.asked(), 4);
}

/// The whole answer has a time, however little by little it comes.
#[test]
fn it_does_not_wait_for_ever() {
    let silent = |_: &str, _: usize, _: &mut Stream| std::thread::sleep(Duration::from_secs(30));
    let half = |_: &str, _: usize, s: &mut Stream| {
        let _ = write!(s, "HTTP/1.1 200 X\r\ncontent-length: 5000\r\n\r\n");
        for _ in 0..300 {
            let _ = s.write_all(b"#").and_then(|()| s.flush());
            std::thread::sleep(Duration::from_millis(100));
        }
    };
    let head = |_: &str, _: usize, s: &mut Stream| {
        let _ = write!(s, "HTTP/1.1 200 X\r\n");
        for n in 0..300 {
            let _ = write!(s, "x-{n}: y\r\n").and_then(|()| s.flush());
            std::thread::sleep(Duration::from_millis(100));
        }
    };
    for h in [Home::new(silent), Home::new(half), Home::new(head)] {
        in_time(&h);
        assert!(h.fails(NOW).contains("in time"));
        assert_eq!(h.version(), None);
    }
    // One that takes the connection and does not even begin with TLS.
    let mut h = Home::new(silent);
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    h.set.sources[0].address = format!("https://{}/", l.local_addr().unwrap());
    in_time(&h);
}

/// Without the notes on the disk, which can take seconds on a busy one.
fn in_time(h: &Home) {
    let c = Client::new(&h.set).unwrap();
    let t = Instant::now();
    let r = c.get(&h.set.sources[0].address, None, None);
    let took = t.elapsed();
    assert!(r.err().unwrap().text.contains("in time"));
    assert!(took < h.set.patience + Duration::from_secs(1), "{took:?}");
}

#[test]
fn it_takes_no_more_than_the_limit() {
    // It says how much, and it does not.
    let says = Home::new(|_, _, s| {
        let _ = write!(s, "HTTP/1.1 200 X\r\ncontent-length: 99999999999\r\n\r\n");
        let _ = s.flush();
        std::thread::sleep(Duration::from_secs(30));
    });
    assert!(says.fails(NOW).contains("larger than 100000 bytes"));
    let c = Client::new(&says.set).unwrap();
    let t = Instant::now();
    assert!(c.get(&says.set.sources[0].address, None, None).is_err());
    assert!(
        t.elapsed() < Duration::from_secs(2),
        "it waited for what it refuses"
    );
    let chunks = Home::new(|_, _, s| {
        let _ = write!(s, "HTTP/1.1 200 X\r\ntransfer-encoding: chunked\r\n\r\n");
        while write!(s, "1000\r\n{}\r\n", "#".repeat(4096)).is_ok() {}
    });
    assert!(chunks.fails(NOW).contains("larger than 100000 bytes"));
    let heads = Home::new(|_, _, s| {
        let _ = write!(s, "HTTP/1.1 200 X\r\n");
        while write!(s, "x: {}\r\n", "y".repeat(1000)).is_ok() {}
    });
    assert!(heads.fails(NOW).contains("cannot be understood"));
    // Exactly as much as it may be.
    let full = Home::new(|_, _, s| {
        let l = list(&[BAD]);
        let l = format!("{}{l}", "#\n".repeat((100_000 - l.len()) / 2));
        say(
            s,
            200,
            "",
            &format!("{l}{}", "\n".repeat(100_000 - l.len())),
        );
    });
    assert_eq!(full.ask(NOW), Outcome::Taken);
}

/// Whoever sits on the line can end it early, and what is left can look like a whole list.
#[test]
fn a_list_that_is_cut_short_does_not_take_the_place_of_a_good_one() {
    type Cut = fn(&mut Stream, &str);
    let cuts: [(&str, Cut); 4] = [
        ("shorter than it says", |s, l| {
            let _ = write!(
                s,
                "HTTP/1.1 200 X\r\ncontent-length: {}\r\n\r\n{l}",
                l.len() + 200
            );
            end(s);
        }),
        ("shorter, and without a goodbye", |s, l| {
            let _ = write!(
                s,
                "HTTP/1.1 200 X\r\ncontent-length: {}\r\n\r\n{l}",
                l.len() + 200
            );
            let _ = s.flush();
        }),
        ("no length, and without a goodbye", |s, l| {
            let _ = write!(s, "HTTP/1.1 200 X\r\nconnection: close\r\n\r\n{l}");
            let _ = s.flush();
        }),
        ("without the last chunk", |s, l| {
            let _ = write!(
                s,
                "HTTP/1.1 200 X\r\ntransfer-encoding: chunked\r\n\r\n{:x}\r\n{l}\r\n",
                l.len()
            );
            end(s);
        }),
    ];
    for (what, cut) in cuts {
        let h = Home::new(move |_, n, s| match n {
            0 => say(s, 200, "", &list(&[BAD, "198.51.100.8"])),
            _ => cut(s, &list(&[BAD])),
        });
        assert_eq!(h.ask(NOW), Outcome::Taken);
        let before = h.version();
        let e = h.fails(NOW + HOUR);
        assert!(
            e.contains("too early") || e.contains("could be cut short"),
            "{what}: {e}"
        );
        assert_eq!(h.version(), before, "{what}");
    }
}

#[test]
fn what_is_no_list_is_not_taken() {
    let packed = Home::new(|_, _, s| say(s, 200, "Content-Encoding: gzip\r\n", &list(&[BAD])));
    assert!(packed.fails(NOW).contains("packed"));
    for page in ["<html>We are moving</html>", "", "\0\0\0\0"] {
        let h = Home::new(move |_, n, s| match n {
            0 => say(s, 200, "ETag: \"good\"\r\n", &list(&[BAD])),
            _ => say(s, 200, "ETag: \"wrong\"\r\n", page),
        });
        assert_eq!(h.ask(NOW), Outcome::Taken);
        let before = h.version();
        assert!(h.fails(NOW + HOUR).contains("was not taken"));
        assert_eq!(h.version(), before);
        // The name of the wrong one is not remembered, or it would never be corrected.
        h.fails(NOW + 2 * HOUR);
        assert!(h.server.last().contains("\"good\""), "{}", h.server.last());
    }
    let garbage = Home::new(|_, _, s| {
        let _ = s.write_all(b"SSH-2.0-x\r\n\r\n");
        end(s);
    });
    assert!(garbage.fails(NOW).contains("cannot be understood"));
}

/// Feodo Tracker has had times without a single entry.
#[test]
fn a_list_without_entries_is_a_list() {
    let h = Home::new(|_, n, s| match n {
        0 => say(s, 200, "", &list(&[BAD])),
        _ => say(s, 200, "", &list(&[])),
    });
    assert_eq!(h.ask(NOW), Outcome::Taken);
    assert_eq!(h.ask(NOW + HOUR), Outcome::Taken);
    assert_eq!((h.note().problem, h.note().failed), (None, 0));
}

#[test]
fn it_talks_only_to_the_one_with_the_right_certificate() {
    let mut h = Home::new(|_, _, s| say(s, 200, "", &list(&[BAD])));
    let other = folder();
    let foreign = serve(other.path(), |_, _, s| say(s, 200, "", ""));
    h.set.ca_file = foreign.ca.clone();
    assert!(h.fails(NOW).contains("certificate"));
    assert_eq!(h.server.asked(), 0, "it asked before it knew who is there");
    h.set.sources[0].address = format!("http://{}/", h.server.at);
    let e = Fetcher::new(h.set.clone()).err().unwrap();
    assert!(e.contains("https://") && !e.contains(&h.server.at), "{e}");
    h.set.sources = known();
    h.set.ca_file = h.dir.path().join("none");
    assert!(Fetcher::new(h.set.clone()).is_err());
    std::fs::write(&h.set.ca_file, "nothing").unwrap();
    assert!(
        Fetcher::new(h.set.clone())
            .err()
            .unwrap()
            .contains("no certificate")
    );
}

/// Such a name goes back to the source, and into a file.
#[test]
fn odd_names_of_versions_are_forgotten() {
    for tag in ["x".repeat(600), "caf\u{e9}".into(), String::new()] {
        let more = format!("ETag: {tag}\r\n");
        let h = Home::new(move |_, _, s| say(s, 200, &more, &list(&[BAD])));
        assert_eq!(h.ask(NOW), Outcome::Taken);
        assert_eq!(h.note().etag.filter(|e| !e.is_empty()), None);
        assert_eq!(h.ask(NOW + HOUR), Outcome::Unchanged);
    }
}

/// A folder that others write to: nothing is read from a pipe or written through a link.
#[test]
fn pipes_and_links_in_the_folder() {
    let h = Home::new(|_, _, s| say(s, 200, "", &list(&[BAD])));
    let mine = h.dir.path().join("mine");
    std::fs::write(&mine, "keep").unwrap();
    std::fs::create_dir(&h.set.dir).unwrap();
    for f in ["feodo.list", "feodo.new", "feodo.fetch", "feodo.fetch.new"] {
        std::os::unix::fs::symlink(&mine, h.set.dir.join(f)).unwrap();
    }
    let _ = Fetcher::new(h.set.clone()).map(|mut f| f.fetch("feodo", NOW, false));
    assert_eq!(std::fs::read_to_string(&mine).unwrap(), "keep");
    let h = Home::new(|_, _, s| say(s, 200, "", &list(&[BAD])));
    std::fs::create_dir(&h.set.dir).unwrap();
    pipe(&h.set.dir.join("feodo.fetch"));
    pipe(&h.set.dir.join("feodo.list"));
    let t = Instant::now();
    let _ = Fetcher::new(h.set.clone()).map(|mut f| f.fetch("feodo", NOW, false));
    assert!(t.elapsed() < Duration::from_secs(5));
}

fn pipe(at: &Path) {
    let s = std::process::Command::new("mkfifo").arg(at).status();
    assert!(s.unwrap().success());
}

#[test]
fn the_lists_that_need_no_key() {
    let all = known();
    assert!(all.iter().all(|s| s.address.starts_with("https://")));
    let usual: Vec<_> = Settings::default()
        .sources
        .into_iter()
        .map(|s| s.name)
        .collect();
    assert_eq!(usual, ["feodo", "sslbl-certificates", "sslbl-addresses"]);
}
