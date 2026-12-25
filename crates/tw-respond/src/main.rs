//! The command line of `tw-respond`.
#![forbid(unsafe_code)]

use serde_json::Value;
use std::net::IpAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;
use tw_respond::clock::{Stamp, System, shown};
use tw_respond::config::{Config, Mode};
use tw_respond::core::{Core, undo_command};
use tw_respond::crowdsec::Crowdsec;
use tw_respond::firewall::Firewall;
use tw_respond::never::Never;
use tw_respond::state::{Action, Phase, Points};
use tw_respond::unifi::Unifi;
use tw_respond::{http, serve};

const HELP: &str = "tw-respond: blocks an address for a limited time

  tw-respond list              what is blocked now, why, until when, and how to undo it
  tw-respond list --all        also what is over
  tw-respond undo NUMBER       undo one action, by its number or its address
  tw-respond undo-all          undo all of them
  tw-respond stop              take all blocks away and do nothing more; works even
                               if the running program hangs
  tw-respond resume            go on after a stop, or after it has halted itself

  tw-respond check             read the settings and say what they mean
  tw-respond health            succeed if it runs and has no trouble
  tw-respond run               the program itself

  --config FILE                default: /etc/hushwatch/respond.toml
";

const CONFIG: &str = "/etc/hushwatch/respond.toml";

fn main() -> ExitCode {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    let mut config = PathBuf::from(CONFIG);
    if let Some(i) = args.iter().position(|a| a == "--config") {
        if i + 1 >= args.len() {
            eprintln!("--config needs a file");
            return ExitCode::from(2);
        }
        config = args.remove(i + 1).into();
        args.remove(i);
    }
    let words: Vec<&str> = args.iter().map(String::as_str).collect();
    let known = matches!(
        words[..],
        ["run" | "check" | "health" | "list" | "undo-all" | "stop" | "resume"]
            | ["list", "--all"]
            | ["undo", _]
    );
    if !known {
        print!("{HELP}");
        let asked = matches!(words[..], [] | ["help" | "--help" | "-h"]);
        return ExitCode::from(if asked { 0 } else { 2 });
    }
    match command(&words, &config) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("tw-respond: {e}");
            ExitCode::FAILURE
        }
    }
}

fn firewall(c: &Config) -> Result<Option<Box<dyn Firewall>>, String> {
    Ok(match (&c.crowdsec, &c.unifi) {
        (Some(x), _) => Some(Box::new(Crowdsec::new(x)?)),
        (_, Some(x)) => Some(Box::new(Unifi::new(x)?)),
        _ => None,
    })
}

fn command(words: &[&str], config: &std::path::Path) -> Result<(), String> {
    let cfg = Config::read(config)?;
    if words == ["check"] {
        return check(&cfg);
    }
    if !cfg.state.is_dir() {
        return Err(format!("{}: there is no such folder", cfg.state.display()));
    }
    let core = Core::new(
        cfg.clone(),
        Box::new(System),
        firewall(&cfg)?,
        Points::default(),
    );
    match words {
        ["run"] => serve::run(Arc::new(core)),
        ["health"] => health(&core),
        ["list"] => list(&core, false),
        ["list", "--all"] => list(&core, true),
        ["undo", which] => {
            let address = which.parse::<IpAddr>().ok();
            let this = |a: &Action| a.id == *which || Some(a.address) == address;
            let ids = core
                .undo(this)
                .or_else(|e| without_record(&core, this, &e))?;
            if ids.is_empty() {
                return Err(format!(
                    "there is no action {which:?} now; see: tw-respond list"
                ));
            }
            finish(&core, &ids)
        }
        ["undo-all"] => {
            let ids = core
                .undo(|_| true)
                .or_else(|e| without_record(&core, |_| true, &e))?;
            if ids.is_empty() {
                println!("There was nothing to undo.");
                return Ok(());
            }
            finish(&core, &ids)
        }
        ["stop"] => {
            let r = core.stop(http::PATIENCE + Duration::from_secs(1));
            // For the record; it may be held by a program that hangs.
            if let Ok(Some(_only)) = core.store().only_one() {
                core.tick();
            }
            let n = r?;
            println!("Stopped. {n} blocks were taken away at the firewall, and none is left.");
            println!("Nothing new is done until: tw-respond resume");
            Ok(())
        }
        ["resume"] => {
            core.resume()?;
            println!("It goes on. Mode: {}.", cfg.mode.name());
            Ok(())
        }
        _ => Err("no such command".into()),
    }
}

/// The record cannot be changed, as when the running program hangs while it
/// holds it. The blocks are taken away all the same; the program then finds
/// them gone and leaves it at that.
fn without_record(
    core: &Core,
    which: impl Fn(&Action) -> bool,
    why: &str,
) -> Result<Vec<String>, String> {
    let s = core.store().read()?;
    let ids: Vec<String> = (s.actions.iter())
        .filter(|a| !a.over() && which(a))
        .map(|a| a.id.clone())
        .collect();
    if ids.is_empty() {
        return Ok(ids);
    }
    core.clear_some(&ids)?;
    Err(format!(
        "{} taken away at the firewall, but this could not be noted ({why}). \
         To be sure that nothing new is blocked: tw-respond stop",
        ids.join(", ")
    ))
}

/// Sees to it that these are gone, whether or not the program is running.
fn finish(core: &Core, ids: &[String]) -> Result<(), String> {
    if let Some(_only) = core.store().only_one()? {
        for _ in 0..3 {
            core.tick();
            if core.wait_over(ids, Duration::from_millis(100)) {
                break;
            }
        }
    }
    // The firewall may be slow, so not only once.
    let mut tries = 0;
    while !core.wait_over(ids, Duration::from_secs(8)) {
        // The running program hangs, or waits for something.
        tries += 1;
        match core.clear_some(ids) {
            Ok(()) => {
                println!("The running program did not do it, so it was done without it.");
                break;
            }
            Err(e) if tries == 3 => {
                return Err(format!(
                    "NOT UNDONE YET: {e}\nIt is noted, and tw-respond goes on trying while it runs. \
                     Look again with: tw-respond list"
                ));
            }
            Err(_) => {}
        }
    }
    println!("Undone: {}", ids.join(", "));
    println!(
        "These addresses are left alone for a day. To never touch one, add it to the never-touch list."
    );
    Ok(())
}

fn span(secs: i64) -> String {
    match secs.max(0) {
        s @ 0..120 => format!("{s} seconds"),
        s @ 120..7200 => format!("{} minutes", s / 60),
        s => format!("{} hours {} minutes", s / 3600, s % 3600 / 60),
    }
}

fn alive(core: &Core) -> (Option<i64>, Option<String>) {
    let read = || {
        let b = std::fs::read(core.cfg().state.join("alive.json")).ok()?;
        let v: Value = serde_json::from_slice(&b).ok()?;
        let at: Stamp = serde_json::from_value(v["at"].clone()).ok()?;
        Some((
            at.until(&core.now()),
            v["problem"].as_str().map(str::to_string),
        ))
    };
    read().map_or((None, None), |(age, p)| (Some(age), p))
}

fn health(core: &Core) -> Result<(), String> {
    match alive(core) {
        (Some(age), None) if age <= 90 => core.store().read().map(|_| ()),
        (Some(age), Some(p)) if age <= 90 => Err(p),
        _ => Err("it does not run".into()),
    }
}

fn check(cfg: &Config) -> Result<(), String> {
    firewall(cfg)?;
    let n = Never::read(&cfg.never_touch)?;
    println!("Mode: {}.", cfg.mode.name());
    println!(
        "{}",
        match cfg.mode {
            Mode::Off => "Nothing is decided and nothing is done.",
            Mode::DryRun =>
                "It is written down what would be done. The firewall is not asked anything.",
            Mode::Live => "Addresses are really blocked.",
        }
    );
    let hours = |s| span(s);
    println!(
        "A block lasts {}, and {} when it happens again.",
        hours(cfg.first_secs),
        hours(cfg.repeat_secs)
    );
    println!(
        "Never touched: {} entries in {}.",
        n.len(),
        cfg.never_touch.display()
    );
    match cfg.planted_names.len() {
        0 => println!("{}.", serve::NO_NAMES),
        n => println!(
            "Planted account names: {n}. Only a sign-in at a canary with one of them counts."
        ),
    }
    println!(
        "Your own public addresses: {}.",
        match cfg.own_public.len() {
            0 => "none given".to_string(),
            n => format!("{n} entries"),
        }
    );
    if cfg.lab.documentation_addresses {
        println!("Addresses for documentation may be blocked, as in a test network.");
    }
    Ok(())
}

fn list(core: &Core, all: bool) -> Result<(), String> {
    let (now, cfg) = (core.now(), core.cfg());
    let s = core.store().read()?;
    println!("Mode: {}", cfg.mode.name());
    if core.store().stopped() {
        println!("STOPPED by hand. Nothing new is done until: tw-respond resume");
    }
    if let Some(h) = &s.halted {
        println!("HALTED itself {} ago: {}", span(h.at.until(&now)), h.why);
    }
    match Never::read(&cfg.never_touch) {
        Ok(n) => println!("Never touched: {} entries", n.len()),
        Err(e) => println!("Nothing new is done: {e}"),
    }
    if cfg.planted_names.is_empty() {
        println!("{}", serve::NO_NAMES);
    }
    match alive(core) {
        (Some(age), p) if age <= 90 => {
            if let Some(p) = p {
                println!("TROUBLE with the firewall: {p}");
            }
        }
        (Some(age), _) => println!("NOT RUNNING: last seen {} ago", span(age)),
        _ => println!("NOT RUNNING"),
    }
    let shown: Vec<&Action> = s.actions.iter().filter(|a| all || !a.over()).collect();
    if shown.is_empty() {
        println!("\nNothing is blocked.");
    }
    for a in shown {
        println!("\n{}  {}", a.address, words(a, &now));
        println!("  number:   {}", a.id);
        println!("  since:    {}", shown_at(&a.made));
        println!("  why:      {}: {}", a.rule, a.evidence);
        if !a.over() {
            println!("  undo:     {}", undo_command(&a.id));
        }
    }
    Ok(())
}

fn shown_at(s: &Stamp) -> String {
    shown(s.wall)
}

fn words(a: &Action, now: &Stamp) -> String {
    let left = span(a.left(now));
    let why = a.why_ended.as_deref().unwrap_or("");
    match (a.phase, a.live) {
        (Phase::Planned, _) => format!("is about to be blocked, for {left}"),
        (Phase::Active, true) => format!("is BLOCKED for another {left}"),
        (Phase::Active, false) => format!("would be blocked for another {left} (dry-run)"),
        (Phase::Lifting, _) => format!("is being freed: {why}"),
        (Phase::Ended, true) => format!("is free again: {why}"),
        (Phase::Ended, false) => format!("would be free again: {why} (dry-run)"),
    }
}
