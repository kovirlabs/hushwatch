//! How much of what each device reaches outside is explained by lookups, in a folder of
//! Zeek logs (JSON, also gzipped): for trying `connects_without_lookup` on recorded
//! traffic. It counts as the engine does, but has no learning time. It only reads the
//! folder, writes no file and talks to nobody.
//!
//! ```text
//! cargo run --release -p hushwatch-engine --example without_lookup -- FOLDER INSIDE[,INSIDE...] [WITHIN_DAYS]
//! ```
//!
//! INSIDE are the networks at home, such as 192.0.2.0/24. **What it prints has the
//! addresses of real devices, and of whom they talk to.** Do not pass it on.

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Instant;
use tw_event::Source;
use tw_ingest::{Format, read_line};
use tw_signal::{QuietDevices, Settings, Site, Store, Witness, shares};

const DAY: i64 = 86_400_000_000;

fn format(p: &Path) -> Option<Format> {
    // Such as conn.log, conn.2026-10-05-00-00-00.log.gz or conn.00:00:00-01:00:00.log.
    match p.file_name()?.to_str()?.split_once('.')?.0 {
        "conn" => Some(Format::ZeekConn),
        "dns" => Some(Format::ZeekDns),
        "ssl" => Some(Format::ZeekSsl),
        "http" => Some(Format::ZeekHttp),
        _ => None,
    }
}

fn files(dir: &Path, out: &mut Vec<(PathBuf, Format)>) -> std::io::Result<()> {
    for f in std::fs::read_dir(dir)? {
        let f = f?;
        // Links are not followed.
        let kind = f.file_type()?;
        if kind.is_dir() {
            files(&f.path(), out)?;
        } else if let Some(x) = format(&f.path()).filter(|_| kind.is_file()) {
            out.push((f.path(), x));
        }
    }
    Ok(())
}

fn date(day: i64) -> String {
    let t = jiff::Timestamp::from_microsecond(day * DAY).unwrap_or_default();
    t.strftime("%Y-%m-%d").to_string()
}

fn run(args: &[String]) -> Result<(), String> {
    let (dir, inside, within) = match args {
        [d, i] => (d, i, None),
        [d, i, w] => (d, i, Some(w)),
        _ => return Err("usage: without_lookup FOLDER INSIDE[,INSIDE...] [WITHIN_DAYS]".into()),
    };
    let mut quiet = QuietDevices {
        enabled: true,
        days: 366,
        // Nothing is to be left out for want of room.
        names: 1_000_000,
        contacts: 100_000,
        ..QuietDevices::default()
    };
    if let Some(w) = within {
        quiet.within_days = w.parse().map_err(|e| format!("WITHIN_DAYS: {e}"))?;
    }
    let set = Settings {
        enabled: true,
        days: 366,
        hosts: 10_000,
        quiet,
        ..Settings::default()
    };
    set.quiet.check(&set, true)?;
    let nets = inside.split(',').map(|n| n.trim().parse());
    let site = Site {
        internal: (nets.collect::<Result<_, _>>()).map_err(|e| format!("INSIDE: {e}"))?,
        witnesses: vec![Witness {
            name: "zeek".into(),
            tools: vec![Source::Zeek],
            silent_secs: 900,
        }],
        ..Site::default()
    };
    let mut all = vec![];
    files(Path::new(dir), &mut all).map_err(|e| format!("{dir}: {e}"))?;
    all.sort_by(|a, b| a.0.cmp(&b.0));
    let (mut store, now) = (Store::new(set, site), Instant::now());
    let mut days: BTreeMap<i64, ()> = BTreeMap::new();
    let (mut lines, mut bad, mut answers) = (0u64, 0u64, 0u64);
    for (p, f) in &all {
        let says = |e: std::io::Error| format!("{}: {e}", p.display());
        let file = std::fs::File::open(p).map_err(says)?;
        let r: Box<dyn Read> = if p.extension().is_some_and(|e| e == "gz") {
            Box::new(flate2::read::MultiGzDecoder::new(file))
        } else {
            Box::new(file)
        };
        let name = p.display().to_string();
        for (n, l) in BufReader::new(r).split(b'\n').enumerate() {
            let l = l.map_err(says)?;
            if l.is_empty() {
                continue;
            }
            lines += 1;
            let e = std::str::from_utf8(&l).ok().map(|l| read_line(*f, l));
            let Some(Ok(e)) = e else {
                bad += 1;
                continue;
            };
            let Some(t) = e.ts_micros else { continue };
            days.insert(t.div_euclid(DAY), ());
            let port = e.flow.and_then(|f| f.dst_port);
            if e.kind == "dns" && port == Some(53) && !e.raw["rcode"].is_null() {
                answers += 1;
            }
            store.see((&name, n as u64 + 1), "zeek", &e, t, now);
        }
    }
    println!("{} files, {lines} lines, {bad} not understood", all.len());
    println!(
        "{answers} lookups answered on port 53. If there are hardly any, the rest means nothing."
    );
    for d in days.keys() {
        println!("\n{}", date(*d));
        table(&store, Some(*d));
    }
    if days.len() > 1 {
        println!("\nall days");
        table(&store, None);
    }
    Ok(())
}

/// The first days have fewer lookups to rest on, so more seems unexplained.
fn table(store: &Store, day: Option<i64>) {
    println!(
        "{:<40} {:>9} {:>9} {:>7} {:>9} {:>5}  the most",
        "device", "explained", "without", "share", "addresses", "asks"
    );
    for s in shares(store, day) {
        let all = f64::from(s.named + s.unnamed).max(1.0);
        let to: Vec<String> = (s.to.iter().take(3))
            .map(|(a, n)| format!("{a} ({n})"))
            .collect();
        println!(
            "{:<40} {:>9} {:>9} {:>6.0}% {:>9} {:>5}  {}",
            s.device.to_string(),
            s.named,
            s.unnamed,
            f64::from(s.unnamed) / all * 100.0,
            s.addresses,
            if s.asks { "yes" } else { "no" },
            to.join(", ")
        );
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}
