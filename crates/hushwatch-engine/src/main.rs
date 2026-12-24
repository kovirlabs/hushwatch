//! The engine's command line.
#![forbid(unsafe_code)]

use hushwatch_engine::config::Config;
use hushwatch_engine::run::{Engine, once};
use serde_json::json;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;
use tw_ingest::Format;

const HELP: &str = "hushwatch-engine: looks for attack patterns in events (log only)

  hushwatch-engine run CONFIG       follow the inputs and store detections
  hushwatch-engine check CONFIG     read the configuration and say if it is right
  hushwatch-engine health CONFIG    succeed if a running engine reported lately
  hushwatch-engine templates CONFIG [TEXT]
                                    list the messages learned for each source, or
                                    for those with TEXT in their name
  hushwatch-engine series CONFIG [TEXT]
                                    list whose behaviour is followed, or those
                                    with TEXT in their name; for a whole name as
                                    listed, every hour
  hushwatch-engine once [--rules FILE] FORMAT:FILE ...
                                    read files once and print detections

Formats: zeek-conn zeek-dns zeek-ssl zeek-http zeek-ssh zeek-x509 zeek-dhcp
zeek-stats zeek-capture-loss suricata-eve wazuh-alerts flowlanes opencanary
";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let r = match args[..] {
        ["run", c] => run(Path::new(c)),
        ["check", c] => Config::read(Path::new(c)).map(|_| println!("the configuration is right")),
        ["health", c] => health(Path::new(c)),
        ["templates", c] => templates(c, ""),
        ["templates", c, only] => templates(c, only),
        ["series", c] => series(c, ""),
        ["series", c, only] => series(c, only),
        ["once", ref rest @ ..] => replay(rest),
        _ => {
            print!("{HELP}");
            Ok(())
        }
    };
    match r {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("hushwatch-engine: {e}");
            ExitCode::FAILURE
        }
    }
}

/// Runs until the program is ended. Being ended at any moment is safe: the
/// place recorded in each input is always one whose detections are stored.
fn run(c: &Path) -> Result<(), String> {
    let e = Engine::start(Config::read(c)?)?;
    eprintln!("hushwatch-engine: running, log only");
    loop {
        std::thread::sleep(Duration::from_secs(600));
        eprintln!("hushwatch-engine: {}", e.status());
    }
}

fn health(c: &Path) -> Result<(), String> {
    let f = Config::read(c)?.state.join("status.json");
    let age = std::fs::metadata(f)
        .and_then(|m| m.modified())
        .map_err(|e| e.to_string())?;
    match age.elapsed() {
        Ok(a) if a > Duration::from_secs(120) => Err(format!("no report for {} s", a.as_secs())),
        _ => Ok(()),
    }
}

fn templates(c: &str, only: &str) -> Result<(), String> {
    use std::io::Write;
    let c = Config::read(Path::new(c))?;
    let list = hushwatch_engine::catalogue::list(&c.state, &c.templates, only)?;
    // Whoever reads it may stop early.
    let _ = std::io::stdout().write_all(list.as_bytes());
    Ok(())
}

fn series(c: &str, only: &str) -> Result<(), String> {
    use std::io::Write;
    let c = Config::read(Path::new(c))?;
    let list = tw_signal::list(
        &c.state,
        &c.series,
        &hushwatch_engine::series::site(&c),
        only,
    )?;
    let _ = std::io::stdout().write_all(list.as_bytes());
    Ok(())
}

fn replay(args: &[&str]) -> Result<(), String> {
    let (rules, files) = match args {
        ["--rules", f, rest @ ..] => {
            let s = std::fs::read_to_string(f).map_err(|e| format!("{f}: {e}"))?;
            (tw_rules::Config::parse(&s)?, rest)
        }
        rest => (tw_rules::Config::default(), rest),
    };
    let mut inputs = Vec::new();
    for a in files {
        let (f, p) = a.split_once(':').ok_or(format!("{a}: write FORMAT:FILE"))?;
        inputs.push((
            Format::from_name(f).ok_or(format!("unknown format {f}"))?,
            PathBuf::from(p),
        ));
    }
    let (found, tally, stats) = once(rules, &inputs)?;
    for d in &found {
        println!("{}", hushwatch_engine::index::document(d));
    }
    eprintln!(
        "{}",
        json!({"balanced": tally.balanced(), "sources": tally.by_source, "rules": stats})
    );
    Ok(())
}
