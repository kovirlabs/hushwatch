//! hushwatch-lists's command line.
#![forbid(unsafe_code)]

use hushwatch_lists::{Fetcher, Outcome, Settings, Source, known};
use std::process::ExitCode;
use std::time::{Duration, SystemTime};

const HELP: &str = "hushwatch-lists: fetches lists of known bad marks for hushwatch-engine

  hushwatch-lists run          fetch them, for ever
  hushwatch-lists fetch [NAME [anyway]]
                               ask now, for all or for one; anyway: take it also if
                               it is empty, much smaller or larger than the last
                               one, or partly unreadable
  hushwatch-lists health       succeed if a running `run` was at work lately

It takes its settings from the environment:
  HUSHWATCH_LISTS_DIR          where the lists go (/lists)
  HUSHWATCH_LISTS_NAMES        which, of: feodo sslbl-certificates sslbl-addresses
                               sslbl-ja3 (the first three)
  HUSHWATCH_LISTS_MINUTES      how often to ask for each (60; 5 at least)
  HUSHWATCH_LISTS_MAX_MB       largest list (16); the engine has a limit too, max_bytes
  HUSHWATCH_LISTS_PROXY        such as http://192.0.2.1:3128 (none)
  HUSHWATCH_LISTS_CA_FILE      certificates of the authorities to believe
                               (/etc/ssl/certs/ca-certificates.crt)
  HUSHWATCH_LISTS_URL_FEODO    another address for a list, in case it moves; the
                               others are ..._SSLBL_CERTIFICATES and so on
";

/// The file that shows that `run` is at work.
const ALIVE: &str = "fetching";
/// One round can take the whole patience for each list.
const LATE: Duration = Duration::from_secs(900);

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let r = match args[..] {
        ["run"] => run(),
        ["fetch"] => fetch(None, false),
        ["fetch", name] => fetch(Some(name), false),
        ["fetch", name, "anyway"] => fetch(Some(name), true),
        ["health"] => health(),
        [] | ["help" | "--help" | "-h"] => {
            print!("{HELP}");
            Ok(())
        }
        _ => Err("not understood; without anything it says what there is".into()),
    };
    match r {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("hushwatch-lists: {e}");
            ExitCode::FAILURE
        }
    }
}

/// A setting. An empty one counts as not given.
fn var(name: &str, default: &str) -> String {
    let v = std::env::var(format!("HUSHWATCH_LISTS_{name}")).unwrap_or_default();
    if v.is_empty() { default.into() } else { v }
}

fn number(name: &str, default: &str, most: u64) -> Result<u64, String> {
    let n = var(name, default).parse().ok();
    n.filter(|n| (1..=most).contains(n))
        .ok_or_else(|| format!("HUSHWATCH_LISTS_{name} must be 1 to {most}"))
}

fn sources() -> Result<Vec<Source>, String> {
    let usual = tw_marks::OPEN_LISTS.map(|l| l.0).join(" ");
    let mut all: Vec<Source> = vec![];
    for n in var("NAMES", &usual).split_whitespace() {
        let s = known().into_iter().find(|s| s.name == n);
        let mut s = s.ok_or_else(|| format!("HUSHWATCH_LISTS_NAMES: there is no list {n:?}"))?;
        let own = format!("URL_{}", n.to_uppercase().replace('-', "_"));
        s.address = var(&own, &s.address);
        if !all.contains(&s) {
            all.push(s);
        }
    }
    Ok(all)
}

fn fetcher() -> Result<Fetcher, String> {
    let megabytes = number("MAX_MB", "16", 128)?;
    Fetcher::new(Settings {
        dir: var("DIR", "/lists").into(),
        sources: sources()?,
        every: Duration::from_secs(60 * number("MINUTES", "60", 7 * 24 * 60)?),
        max_bytes: usize::try_from(megabytes << 20).map_err(|e| e.to_string())?,
        ca_file: var("CA_FILE", "/etc/ssl/certs/ca-certificates.crt").into(),
        proxy: Some(var("PROXY", "")).filter(|p| !p.is_empty()),
        ..Settings::default()
    })
}

fn now() -> i64 {
    let t = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH);
    t.map_or(0, |t| i64::try_from(t.as_micros()).unwrap_or(i64::MAX))
}

fn run() -> Result<(), String> {
    let mut f = fetcher()?;
    let names = f.names();
    eprintln!("hushwatch-lists: fetching {}", names.join(" "));
    let mut last = std::collections::BTreeMap::new();
    let mut ahead = std::collections::BTreeSet::new();
    loop {
        // A new file each time, so that nothing is written through a link.
        let alive = f.dir().join(ALIVE);
        let _ = std::fs::remove_file(&alive);
        if let Err(e) = std::fs::File::create_new(&alive) {
            eprintln!("hushwatch-lists: {}: {e}", alive.display());
        }
        for n in &names {
            if !f.due(n, now()) {
                if f.clock_was_wrong(n, now()) && ahead.insert(n.clone()) {
                    eprintln!(
                        "hushwatch-lists: {n}: it was last asked for at a time that lies ahead of this machine's clock, which is wrong or was; the pause begins again"
                    );
                }
                continue;
            }
            ahead.remove(n);
            let said = match f.fetch(n, now(), false) {
                Ok(Outcome::TooEarly(_)) => continue,
                Ok(Outcome::Taken) => "a new list".into(),
                Ok(Outcome::Unchanged) => "nothing new".into(),
                Ok(Outcome::Failed(e)) | Err(e) => e,
            };
            // The same again each hour says nothing.
            if last.get(n) != Some(&said) {
                eprintln!("hushwatch-lists: {n}: {said}");
                last.insert(n.clone(), said);
            }
        }
        std::thread::sleep(Duration::from_secs(60));
    }
}

fn fetch(only: Option<&str>, anyway: bool) -> Result<(), String> {
    let mut f = fetcher()?;
    let names = only.map_or_else(|| f.names(), |n| vec![n.into()]);
    let mut failed = false;
    for n in names {
        let said = match f.fetch(&n, now(), anyway) {
            Ok(Outcome::TooEarly(s)) => {
                failed = true;
                format!("it was asked for less than 5 minutes ago; wait {s} s")
            }
            Ok(Outcome::Taken) => "a new list".into(),
            Ok(Outcome::Unchanged) => "nothing new".into(),
            Ok(Outcome::Failed(e)) | Err(e) => {
                failed = true;
                e
            }
        };
        println!("{n}: {said}");
    }
    match failed {
        true => Err("not every list could be fetched; the last good ones stay".into()),
        false => Ok(()),
    }
}

fn health() -> Result<(), String> {
    let f = std::path::Path::new(&var("DIR", "/lists")).join(ALIVE);
    let age = std::fs::symlink_metadata(f).and_then(|m| m.modified());
    let age = age.map_err(|e| e.to_string())?.elapsed();
    match age {
        Ok(a) if a > LATE => Err(format!("nothing done for {} s", a.as_secs())),
        _ => Ok(()),
    }
}
