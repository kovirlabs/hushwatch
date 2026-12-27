//! hushwatch-scorecard's command line.
#![forbid(unsafe_code)]

use hushwatch_scorecard::index::{Access, Index};
use hushwatch_scorecard::judge::Settings;
use hushwatch_scorecard::record::{self, Record};
use hushwatch_scorecard::time::{SECOND, now};
use hushwatch_scorecard::{card, fit_folder, only_reads, platform, read_journal};
use std::collections::HashMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, Instant};
use tw_event::clean;

const HELP: &str = "hushwatch-scorecard: what hushwatch reported of a test of your own network

  hushwatch-scorecard watch [OPTIONS]          before the test, until at least 15
                                               minutes after it: writes down whether
                                               hushwatch is working, and when each
                                               report comes. Stop it with Ctrl-C
  hushwatch-scorecard table JOURNAL [OPTIONS]  afterwards: the result, on the screen
                                               and in two files (.txt and .json)

The index, with a user that may only read:
  --url URL               https://hushwatch-index:9200
  --user NAME             reader
  --password-file FILE    /run/secrets/reader_password
  --ca FILE               /run/secrets/ca.pem

  --dir DIR               where the files are kept (.); not in a git repository

watch:
  --every SECS            time between two looks (10)
  --for SECS              stop by itself after this time

table:
  --clocks-within SECS    the clocks of the two computers differ by at most this much;
                          only used if the journal has no [clock]
  --sensor-within SECS    and those of the sensor and of hushwatch (10)
  --quiet-secs SECS       quiet_secs in [rules] of hushwatch, if it was changed (600)
  --wait SECS             how long after a step a report may come (depends on the kind)
  --ignore-sources LIST   what ignore_sources in [rules] of hushwatch has, with commas.
                          Without this, no step is called missed while hushwatch
                          leaves out events for that reason
  --lost-percent N        packets a sensor may lose and still count as working (5)
";

const OPTIONS: [&str; 13] = [
    "--url",
    "--user",
    "--password-file",
    "--ca",
    "--dir",
    "--every",
    "--for",
    "--clocks-within",
    "--sensor-within",
    "--quiet-secs",
    "--wait",
    "--lost-percent",
    "--ignore-sources",
];

struct Args {
    given: HashMap<String, String>,
    plain: Vec<String>,
}

impl Args {
    fn read(mut a: impl Iterator<Item = String>) -> Result<Args, String> {
        let (mut given, mut plain) = (HashMap::new(), vec![]);
        while let Some(x) = a.next() {
            if !x.starts_with("--") {
                plain.push(x);
            } else if OPTIONS.contains(&x.as_str()) {
                let v = a.next().ok_or(format!("{x} needs a value"))?;
                if given.insert(x.clone(), v).is_some() {
                    return Err(format!("{x} is there twice"));
                }
            } else {
                return Err("there is no such option; see hushwatch-scorecard help".into());
            }
        }
        Ok(Args { given, plain })
    }

    fn text(&self, k: &str, default: &str) -> String {
        self.given.get(k).map_or(default, String::as_str).into()
    }

    fn secs(&self, k: &str, from: i64, to: i64) -> Result<Option<i64>, String> {
        let Some(v) = self.given.get(k) else {
            return Ok(None);
        };
        let v = v.parse().ok().filter(|v| (from..=to).contains(v));
        v.map(Some)
            .ok_or(format!("{k} is a number from {from} to {to}"))
    }

    fn access(&self) -> Access {
        Access {
            url: self.text("--url", "https://hushwatch-index:9200"),
            user: self.text("--user", "reader"),
            password_file: self
                .text("--password-file", "/run/secrets/reader_password")
                .into(),
            ca_file: self.text("--ca", "/run/secrets/ca.pem").into(),
            timeout: Duration::from_secs(20),
        }
    }

    fn dir(&self) -> Result<PathBuf, String> {
        let d = fit_folder(Path::new(&self.text("--dir", ".")))?;
        platform::private_dir(&d).map_err(|e| format!("{}: {e}", d.display()))?;
        Ok(d)
    }
}

fn new_file(dir: &Path, name: &str) -> Result<(PathBuf, std::fs::File), String> {
    let p = dir.join(name);
    let f = platform::new_private(&p).map_err(|e| format!("{}: {e}", p.display()))?;
    Ok((p, f))
}

fn stamp() -> String {
    let t = jiff::Timestamp::from_microsecond(now()).unwrap_or_default();
    t.strftime("%Y%m%dT%H%M%S%3fZ").to_string()
}

fn watch(a: &Args) -> Result<bool, String> {
    let every = a.secs("--every", 1, 60)?.unwrap_or(10);
    let end = a.secs("--for", 1, 40 * 86_400)?;
    let index = Index::new(&a.access())?;
    let dir = a.dir()?;
    // If it cannot be reached now, it may be later; a wrong user stays wrong.
    if let Err(e) = only_reads(&index) {
        eprintln!("hushwatch-scorecard: {e}");
        if e.contains("may change") {
            return Ok(false);
        }
    }
    let (p, mut f) = new_file(&dir, &format!("watch-{}.jsonl", stamp()))?;
    eprintln!(
        "Writing to {}. Stop with Ctrl-C, 15 minutes after the last step at the earliest.",
        p.display()
    );
    let began = Instant::now();
    let stop = || end.is_some_and(|s| began.elapsed() >= Duration::from_secs(s.unsigned_abs()));
    let say = |s: &str| {
        eprintln!(
            "{} {}",
            hushwatch_scorecard::time::show(now()),
            clean(s, 300)
        )
    };
    record::watch(
        &index,
        &mut f,
        Duration::from_secs(every.unsigned_abs()),
        stop,
        say,
    )
    .map_err(|e| format!("{}: {e}", p.display()))?;
    Ok(true)
}

fn table(a: &Args, journal: &str) -> Result<bool, String> {
    let micros = |k, from, to| a.secs(k, from, to).map(|s| s.map(|s| s * SECOND));
    let mut set = Settings::default();
    set.sensor = micros("--sensor-within", 0, 3600)?.unwrap_or(set.sensor);
    set.quiet = micros("--quiet-secs", 0, 86_400)?.unwrap_or(set.quiet);
    set.wait = micros("--wait", 1, 7 * 86_400)?;
    if let Some(l) = a.given.get("--ignore-sources") {
        let one = |s: &str| {
            let s = s.trim();
            let a = s.parse::<std::net::IpAddr>().map(ipnet::IpNet::from);
            a.ok().or(s.parse().ok())
        };
        let all: Option<Vec<_>> = l.split(',').map(one).collect();
        set.ignored = Some(all.ok_or("--ignore-sources has addresses and networks, with commas")?);
    }
    if let Some(p) = a.secs("--lost-percent", 0, 100)? {
        set.limits.lost_percent = p as f64;
    }
    let stated = micros("--clocks-within", 0, 3600)?;
    let dir = a.dir()?;
    let (j, clock) = read_journal(Path::new(journal), stated, now())?;
    let mut notes = Vec::new();
    let mut record = Record::default();
    let files = std::fs::read_dir(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let mut files: Vec<PathBuf> = files.filter_map(|f| Some(f.ok()?.path())).collect();
    files.sort();
    for p in files {
        let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if name.starts_with("watch-")
            && name.ends_with(".jsonl")
            && let Err(e) = record.read(&p)
        {
            notes.push(format!("{} is not used: {e}", clean(name, 60)));
        }
    }
    let index = Index::new(&a.access())?;
    let may = only_reads(&index);
    if let Err(e) = &may
        && e.contains("may change")
    {
        return Err(e.clone());
    }
    let r = card(may.map(|()| &index), &j, clock, &record, &set, notes);
    let name = format!("card-{}", stamp());
    let (txt, mut f) = new_file(&dir, &format!("{name}.txt"))?;
    f.write_all(r.text.as_bytes()).map_err(|e| e.to_string())?;
    let (json, mut f) = new_file(&dir, &format!("{name}.json"))?;
    serde_json::to_writer_pretty(&mut f, &r).map_err(|e| e.to_string())?;
    print!("{}", r.text);
    println!("\nAlso in {} and {}", txt.display(), json.display());
    Ok(r.seen)
}

fn run() -> Result<bool, String> {
    let mut all = std::env::args().skip(1);
    let what = all.next().unwrap_or_default();
    if ["", "help", "--help", "-h"].contains(&what.as_str()) {
        print!("{HELP}");
        return Ok(true);
    }
    let a = Args::read(all)?;
    let plain: Vec<&str> = a.plain.iter().map(String::as_str).collect();
    match (what.as_str(), &plain[..]) {
        ("watch", []) => watch(&a),
        ("table", [journal]) => table(&a, journal),
        _ => Err("see hushwatch-scorecard help".into()),
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::from(3),
        Err(e) => {
            eprintln!("hushwatch-scorecard: {}", clean(&e, 500));
            ExitCode::from(2)
        }
    }
}
