//! hushwatch-feed's command line.
#![forbid(unsafe_code)]

use hushwatch_feed::pull::{Puller, Sensor};
use hushwatch_feed::serve::serve;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

const HELP: &str = "hushwatch-feed: brings a sensor's logs to hushwatch-engine

  hushwatch-feed serve DIR     on the sensor, started by sshd: send the logs
                               below DIR over the connection
  hushwatch-feed pull          on the engine's machine: fetch them, for ever
  hushwatch-feed health        succeed if a running `pull` reported lately

`pull` takes its settings from the environment:
  HUSHWATCH_FEED_HOST          address of the sensor
  HUSHWATCH_FEED_PORT          22
  HUSHWATCH_FEED_USER          hushwatch-feed
  HUSHWATCH_FEED_KEY           file with the private key
  HUSHWATCH_FEED_KNOWN_HOSTS   file with the sensor's host key
  HUSHWATCH_FEED_LOGS          which logs, such as: zeek/conn suricata/eve
  HUSHWATCH_FEED_DIR           where to write them (/sensor)
  HUSHWATCH_FEED_MAX_MB        disk space they may take there (2000)
";

/// What the engine reads.
const LOGS: &str = "zeek/conn zeek/dns zeek/ssl zeek/http zeek/ssh zeek/x509 zeek/dhcp \
                    zeek/stats zeek/capture_loss suricata/eve";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let r = match args[..] {
        ["serve", dir] => {
            let (i, o) = (std::io::stdin().lock(), std::io::stdout().lock());
            serve(Path::new(dir), i, std::io::BufWriter::new(o)).map_err(|e| e.to_string())
        }
        ["pull"] => pull(),
        ["health"] => health(),
        _ => {
            print!("{HELP}");
            Ok(())
        }
    };
    match r {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("hushwatch-feed: {e}");
            ExitCode::FAILURE
        }
    }
}

/// A setting. An empty one counts as not given.
fn var(name: &str, default: &str) -> String {
    let v = std::env::var(format!("HUSHWATCH_FEED_{name}")).unwrap_or_default();
    if v.is_empty() { default.into() } else { v }
}

fn number<T: std::str::FromStr>(name: &str, default: &str) -> Result<T, String> {
    let v = var(name, default);
    v.parse()
        .map_err(|_| format!("HUSHWATCH_FEED_{name}: not a number that fits: {v}"))
}

fn pull() -> Result<(), String> {
    let sensor = Sensor {
        host: var("HOST", ""),
        port: number("PORT", "22")?,
        user: var("USER", "hushwatch-feed"),
        key: PathBuf::from(var("KEY", "/run/secrets/feed_key")),
        known_hosts: PathBuf::from(var("KNOWN_HOSTS", "/run/secrets/feed_known_hosts")),
    };
    sensor.check()?;
    let max: u64 = number("MAX_MB", "2000")?;
    let logs: Vec<String> = var("LOGS", LOGS)
        .split_whitespace()
        .map(Into::into)
        .collect();
    let dir = var("DIR", "/sensor");
    let p = Puller::new(Path::new(&dir), &logs, max.saturating_mul(1_000_000))
        .map_err(|e| format!("{dir}: {e}"))?;
    eprintln!("hushwatch-feed: fetching {}", logs.join(" "));
    Err(p.run(|| sensor.ssh()).to_string())
}

fn health() -> Result<(), String> {
    let f = Path::new(&var("DIR", "/sensor")).join("feed-status.json");
    let age = std::fs::metadata(f).and_then(|m| m.modified());
    let age = age
        .map_err(|e| e.to_string())?
        .elapsed()
        .unwrap_or_default();
    if age > Duration::from_secs(90) {
        return Err(format!("no report for {} s", age.as_secs()));
    }
    Ok(())
}
