//! The program itself: its settings, killed over and over, and no proxy but the one it is told.
#![cfg(unix)]

mod common;

use common::{Server, say, serve};
use std::path::Path;
use std::process::{Command, Output, Stdio};
use std::time::Duration;
use tw_marks::{Format, List, Store};

/// Made up. Addresses for documentation would not do: no list may name those.
fn certificates(from: usize, n: usize) -> String {
    let one = |n: usize| format!("2026-12-01 10:00:00,{n:040x},Made Up C&C\n");
    let head = "# Listingdate,SHA1,Listingreason\n";
    format!("{head}{}", (from..from + n).map(one).collect::<String>())
}

fn program(dir: &Path, s: &Server) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_hushwatch-lists"));
    c.env("HUSHWATCH_LISTS_DIR", dir.join("lists"))
        .env("HUSHWATCH_LISTS_NAMES", "sslbl-certificates")
        .env("HUSHWATCH_LISTS_CA_FILE", &s.ca)
        .env(
            "HUSHWATCH_LISTS_URL_SSLBL_CERTIFICATES",
            format!("https://{}/hidden-word", s.at),
        );
    c
}

fn said(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned() + &String::from_utf8_lossy(&o.stderr)
}

fn version(dir: &Path) -> Option<String> {
    let marks = tw_marks::Settings {
        lists: vec![List {
            name: "sslbl-certificates".into(),
            format: Format::SslblCertificateCsv,
        }],
        ..tw_marks::Settings::default()
    };
    Store::reading(&dir.join("lists"), dir, marks)
        .unwrap()
        .version("sslbl-certificates")
}

#[test]
fn it_fetches_and_says_so() {
    let d = tempfile::tempdir().unwrap();
    let s = serve(d.path(), |_, _, s| say(s, 200, "", &certificates(0, 5)));
    let o = program(d.path(), &s).arg("fetch").output().unwrap();
    assert!(o.status.success(), "{}", said(&o));
    assert_eq!(said(&o), "sslbl-certificates: a new list\n");
    let o = program(d.path(), &s)
        .args(["fetch", "sslbl-certificates", "anyway"])
        .output()
        .unwrap();
    assert!(
        !o.status.success() && said(&o).contains("less than 5 minutes"),
        "{}",
        said(&o)
    );
    assert_eq!(s.asked(), 1);
    let o = program(d.path(), &s)
        .args(["fetch", "other"])
        .output()
        .unwrap();
    assert!(!o.status.success() && said(&o).contains("not one of the lists"));
}

/// The environment names a proxy for other programs; the lists do not go there.
#[test]
fn only_a_proxy_that_is_set_for_it_is_used() {
    let proxy = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let at = format!("http://{}", proxy.local_addr().unwrap());
    proxy.set_nonblocking(true).unwrap();
    let d = tempfile::tempdir().unwrap();
    let s = serve(d.path(), |_, _, s| say(s, 200, "", &certificates(0, 5)));
    let mut c = program(d.path(), &s);
    for n in ["HTTPS_PROXY", "https_proxy", "ALL_PROXY", "HTTP_PROXY"] {
        c.env(n, &at);
    }
    let o = c.arg("fetch").output().unwrap();
    assert!(o.status.success(), "{}", said(&o));
    assert!(proxy.accept().is_err(), "it went to the proxy");
    let d = tempfile::tempdir().unwrap();
    let mut c = program(d.path(), &s);
    c.env("HUSHWATCH_LISTS_PROXY", &at).arg("fetch");
    let mut c = c
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    std::thread::sleep(Duration::from_secs(1));
    assert!(proxy.accept().is_ok(), "it did not go to its proxy");
    c.kill().unwrap();
    c.wait().unwrap();
    assert_eq!(s.asked(), 1);
}

#[test]
fn killed_at_any_moment_there_is_a_whole_list() {
    let d = tempfile::tempdir().unwrap();
    // Another one each time.
    let s = serve(d.path(), |_, n, s| {
        say(s, 200, "", &certificates(n % 7, 3000))
    });
    let o = program(d.path(), &s).arg("fetch").output().unwrap();
    assert!(o.status.success(), "{}", said(&o));
    let mut seen = std::collections::BTreeSet::new();
    let note = d.path().join("lists/sslbl-certificates.fetch");
    for n in 0..60 {
        // Five minutes later.
        let _ = std::fs::remove_file(&note);
        let mut c = program(d.path(), &s);
        let mut c = c
            .arg("fetch")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        std::thread::sleep(Duration::from_millis(5 + n * 4));
        let _ = c.kill();
        c.wait().unwrap();
        seen.insert(version(d.path()).expect("the list is damaged or gone"));
    }
    assert!(
        seen.len() > 3,
        "it was always killed before anything happened: {}",
        seen.len()
    );
}

#[test]
fn it_runs_and_shows_that_it_does() {
    let d = tempfile::tempdir().unwrap();
    let s = serve(d.path(), |_, _, s| say(s, 403, "", ""));
    let health = || program(d.path(), &s).arg("health").output().unwrap();
    assert!(!health().status.success());
    let mut c = program(d.path(), &s);
    let c = c.arg("run").stderr(Stdio::piped()).spawn().unwrap();
    for _ in 0..100 {
        if s.asked() > 0 && health().status.success() {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(health().status.success());
    std::thread::sleep(Duration::from_millis(300));
    let mut c = c;
    c.kill().unwrap();
    let text = said(&c.wait_with_output().unwrap());
    assert!(text.contains("it does not let this program in"), "{text}");
    assert!(
        !text.contains("hidden-word") && !text.contains(&s.at),
        "{text}"
    );
}

#[test]
fn settings_are_checked() {
    let d = tempfile::tempdir().unwrap();
    let s = serve(d.path(), |_, _, s| say(s, 200, "", &certificates(0, 5)));
    for (name, value, why) in [
        ("MINUTES", "4", "5 minutes"),
        ("MINUTES", "often", "HUSHWATCH_LISTS_MINUTES"),
        ("NAMES", "feodo urlhaus", "urlhaus"),
        ("MAX_MB", "0", "HUSHWATCH_LISTS_MAX_MB"),
        (
            "URL_SSLBL_CERTIFICATES",
            "http://127.0.0.1/hidden-word",
            "https://",
        ),
        ("PROXY", "ftp://me:hidden-word@x", "the proxy is not"),
        ("CA_FILE", "/nowhere", "/nowhere"),
    ] {
        let mut c = program(d.path(), &s);
        let o = c
            .env(format!("HUSHWATCH_LISTS_{name}"), value)
            .arg("fetch")
            .output()
            .unwrap();
        let text = said(&o);
        assert!(!o.status.success() && text.contains(why), "{name}: {text}");
        assert!(!text.contains("hidden-word"), "{text}");
    }
    assert_eq!(s.asked(), 0);
}
