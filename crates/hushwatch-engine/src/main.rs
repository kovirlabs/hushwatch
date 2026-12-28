//! The engine's command line.
#![forbid(unsafe_code)]

use hushwatch_engine::config::Config;
use hushwatch_engine::habits;
use hushwatch_engine::lists;
use hushwatch_engine::run::{Engine, once};
use serde_json::json;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;
use tw_device::Order;
use tw_event::Mac;
use tw_ingest::Format;

const HELP: &str = "hushwatch-engine: looks for attack patterns in events (log only)

  hushwatch-engine run CONFIG       follow the inputs and store detections
  hushwatch-engine check CONFIG     read the configuration and say if it is right
  hushwatch-engine health CONFIG    succeed if a running engine reported lately
  hushwatch-engine templates CONFIG [TEXT]
                                    list the messages learned for each source, or
                                    for those with TEXT in their name
  hushwatch-engine devices CONFIG [TEXT]
                                    list the devices on the network, or everything
                                    about those with TEXT in their address or name
  hushwatch-engine devices CONFIG confirm ADDRESS [NAME]
                                    this device is known, and called NAME
  hushwatch-engine devices CONFIG single ADDRESS [no]
                                    say that it does one thing only, as a camera
                                    does: then new names it asks for are reported
  hushwatch-engine devices CONFIG kind ADDRESS KIND|none
                                    say what kind of device it is, such as camera;
                                    a wrong KIND shows which there are
  hushwatch-engine devices CONFIG delete ADDRESS
                                    forget a device and everything about it
  hushwatch-engine series CONFIG [TEXT]
                                    list whose behaviour is followed, or those
                                    with TEXT in their name; for a whole name as
                                    listed, every hour
  hushwatch-engine rhythms CONFIG [TEXT]
                                    list who asks somebody outside at regular times,
                                    or only lines with TEXT in them
  hushwatch-engine absence CONFIG   list whose silence would be noticed, and
                                    what is missing now
  hushwatch-engine habit show CONFIG [DEVICE]
                                    list what is locked as usual, and who accepted a
                                    change; for one DEVICE how far off it is. DEVICE
                                    is an address, or 'account:NAME' in single
                                    quotes: strangers choose such names. Never paste
                                    one with a ' in it into a command; give - for
                                    DEVICE, and paste it when asked
  hushwatch-engine habit accept CONFIG DEVICE \"REASON\" [RULE]
                                    what was reported of this device is meant to be
                                    so: learn it anew. RULE is needed if it was
                                    reported in two ways
  hushwatch-engine habit also CONFIG DEVICE [\"REASON\" WHAT ...]
                                    the same for something that was not reported,
                                    such as queries; without a reason it only shows
                                    what there is
  hushwatch-engine marks CONFIG     list your own marks of attacks: addresses, names,
                                    links, certificates, fingerprints, files
  hushwatch-engine marks CONFIG add MARK WHO \"WHY\" [under] [days=N]
                                    put one on it; WHO says so, and WHY. under: also
                                    all names under it. Give - for MARK, and paste it
                                    when asked: strangers choose such names, and no
                                    shell should read them
  hushwatch-engine marks CONFIG remove MARK
                                    take one off
  hushwatch-engine once [--rules FILE] FORMAT:FILE ...
                                    read files once and print detections

Formats: zeek-conn zeek-dns zeek-ssl zeek-http zeek-ssh zeek-x509 zeek-dhcp
zeek-stats zeek-capture-loss suricata-eve wazuh-alerts flowlanes opencanary
decoys
";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let r = match args[..] {
        ["run", c] => run(Path::new(c)),
        ["check", c] => check(Path::new(c)),
        ["health", c] => health(Path::new(c)),
        ["templates", c] => templates(c, ""),
        ["templates", c, only] => templates(c, only),
        ["devices", c] => devices(c, ""),
        ["devices", c, "confirm", mac] => order(c, mac, |mac| Order::Confirm { mac, name: None }),
        ["devices", c, "confirm", mac, name] => order(c, mac, |mac| Order::Confirm {
            mac,
            name: Some(name.into()),
        }),
        ["devices", c, "single", mac] => order(c, mac, |mac| Order::Single { mac, yes: true }),
        ["devices", c, "single", mac, "no"] => {
            order(c, mac, |mac| Order::Single { mac, yes: false })
        }
        ["devices", c, "kind", mac, kind] => order(c, mac, |mac| Order::Kind {
            mac,
            kind: (kind != "none").then(|| kind.into()),
        }),
        ["devices", c, "delete", mac] => order(c, mac, |mac| Order::Delete { mac }),
        ["devices", c, only] => devices(c, only),
        ["series", c] => series(c, ""),
        ["series", c, only] => series(c, only),
        ["rhythms", c] => rhythms(c, ""),
        ["rhythms", c, only] => rhythms(c, only),
        ["absence", c] => absence(c),
        ["habit", "show", c] => said(c, |c| habits::show(c, "")),
        ["habit", "show", c, only] => said(c, |c| habits::show(c, &named(only)?)),
        ["habit", "accept", c, who, why] => {
            said(c, |c| habits::accept(c, &named(who)?, why, None))
        },
        ["habit", "accept", c, who, why, rule] => {
            said(c, |c| habits::accept(c, &named(who)?, why, Some(rule)))
        }
        ["habit", "also", c, who] => said(c, |c| habits::present(c, &named(who)?)),
        ["habit", "also", c, who, why, ref what @ ..] if !what.is_empty() => {
            said(c, |c| habits::also(c, &named(who)?, why, what))
        }
        ["habit", ..] => Err("habit needs show, accept or also, the configuration, and for the last two a device and a reason; nothing was done".into()),
        ["marks", c] => said(c, lists::marks),
        ["marks", c, "add", mark, by, why, ref more @ ..] => {
            said(c, |c| lists::add(c, &typed(mark, MARK)?, by, why, more))
        }
        ["marks", c, "remove", mark] => said(c, |c| lists::remove(c, &typed(mark, MARK)?)),
        ["marks", ..] => Err("marks needs the configuration, and then nothing, add MARK WHO WHY, or remove MARK; nothing was done".into()),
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

/// Also the owner's file of profiles, with which the engine itself would go on.
fn check(config: &Path) -> Result<(), String> {
    let c = Config::read(config)?;
    if c.profiles.enabled {
        let p = c.profiles.load().map_err(|e| format!("[profiles] {e}"))?;
        for w in &p.warnings {
            println!("[profiles] {w}");
        }
    }
    println!("the configuration is right");
    Ok(())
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

fn devices(c: &str, only: &str) -> Result<(), String> {
    use std::io::Write;
    let c = Config::read(Path::new(c))?;
    let now = hushwatch_engine::index::now_micros();
    let list = tw_device::list(&c.state, &c.devices, now, only)?;
    let _ = std::io::stdout().write_all(list.as_bytes());
    Ok(())
}

fn series(c: &str, only: &str) -> Result<(), String> {
    use std::io::Write;
    let c = Config::read(Path::new(c))?;
    if !c.series.enabled && !hushwatch_engine::series::kept(&c) {
        return Err("the series are switched off ([series] enabled), and there are none".into());
    }
    let site = hushwatch_engine::series::site(&c);
    let list = tw_signal::list(&c.state, &c.series, &site, only)?;
    let _ = std::io::stdout().write_all(list.as_bytes());
    Ok(())
}

fn rhythms(c: &str, only: &str) -> Result<(), String> {
    use std::io::Write;
    let list = hushwatch_engine::rhythms::list(&Config::read(Path::new(c))?, only)?;
    let _ = std::io::stdout().write_all(list.as_bytes());
    Ok(())
}

fn absence(c: &str) -> Result<(), String> {
    use std::io::Write;
    let c = Config::read(Path::new(c))?;
    if !c.series.enabled || !(c.absence.enabled || c.slow.enabled) {
        return Err("it needs [series] enabled, and [absence] or [slow] enabled".into());
    }
    let site = hushwatch_engine::series::site(&c);
    let list = tw_signal::absent(&c.state, &c.series, &c.absence, &c.slow, &site)?;
    let _ = std::io::stdout().write_all(list.as_bytes());
    Ok(())
}

const MARK: &str = "Type or paste the mark, such as bad.example or cert:SHA1, then Enter.";

fn named(who: &str) -> Result<String, String> {
    typed(
        who,
        "Type or paste the name as in the report, such as account:ann, then Enter.",
    )
}

/// `-` stands for a line that is typed or pasted. Strangers choose the names of accounts and
/// of their servers, and there no shell reads them.
fn typed(what: &str, ask: &str) -> Result<String, String> {
    if what != "-" {
        return Ok(what.into());
    }
    eprintln!("{ask}");
    let mut line = String::new();
    let r = std::io::stdin().read_line(&mut line);
    r.map_err(|e| format!("cannot read the name: {e}"))?;
    Ok(line.trim_end_matches(['\r', '\n']).into())
}

/// Reads the configuration, and writes out what comes of it.
fn said(c: &str, what: impl FnOnce(&Config) -> Result<String, String>) -> Result<(), String> {
    use std::io::Write;
    let text = what(&Config::read(Path::new(c))?)?;
    let _ = std::io::stdout().write_all(format!("{}\n", text.trim_end()).as_bytes());
    Ok(())
}

/// Works whether the engine runs or not.
fn order(c: &str, mac: &str, what: impl FnOnce(Mac) -> Order) -> Result<(), String> {
    let c = Config::read(Path::new(c))?;
    let mac = mac.parse();
    let mac = mac.map_err(|()| "write the hardware address as 00:00:5e:00:53:01")?;
    let done = tw_device::carry_out(&c.state, &c.devices, &c.rules.internal, &what(mac))?;
    println!("{done}");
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
