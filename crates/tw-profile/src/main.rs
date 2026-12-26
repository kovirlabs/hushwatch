//! `tw-profile`: checks profiles, and the owner's own file.

use std::path::Path;
use std::process::ExitCode;
use tw_profile::{Problems, Profiles, Settings, check, folder};

const HELP: &str = "\
tw-profile check [FOLDER]       check the profiles in a folder and run their samples
tw-profile own FILE [FOLDER]    check your own file against the profiles
tw-profile list [FOLDER]        all shipped rules, one line each
Without a folder, the profiles that come with this program.";

fn load(dir: Option<&String>, own: Option<&str>) -> Result<Profiles, Problems> {
    let set = Settings::default();
    match dir {
        Some(d) => Profiles::load(&folder(Path::new(d), &set)?, own, &set),
        None => Profiles::shipped(own, &set),
    }
}

fn run(args: &[String]) -> Result<String, Problems> {
    let word = args.first().map(String::as_str);
    match (word, args.len()) {
        (Some("check"), 1 | 2) => {
            let p = load(args.get(1), None)?;
            let (n, s) = (check(&p)?, p.status());
            Ok(format!(
                "{} rules in {} files, {n} samples: all right",
                s.rules, s.files
            ))
        }
        (Some("own"), 2 | 3) => {
            let most = Settings::default().file_bytes as u64;
            let bad = |e: String| Problems(vec![format!("{:?}: {e}", args[1])]);
            let size = std::fs::metadata(&args[1]).map_err(|e| bad(e.to_string()))?;
            if !size.is_file() || size.len() > most {
                return Err(bad(format!("must be a file of up to {most} bytes")));
            }
            let text = std::fs::read_to_string(&args[1]).map_err(|e| bad(e.to_string()))?;
            let p = load(args.get(2), Some(&text))?;
            let s = p.status();
            let mut out = p
                .warnings
                .iter()
                .map(|w| format!("warning: {w}\n"))
                .collect::<String>();
            out += &format!(
                "{} rules of your own, {} turned off",
                s.owner_rules, s.owner_off
            );
            Ok(out)
        }
        (Some("list"), 1 | 2) => {
            let p = load(args.get(1), None)?;
            let line = |(kind, r): (&str, &tw_profile::Rule)| {
                let word = |v: serde_json::Value| v.as_str().unwrap_or("").to_string();
                let (says, from) = (serde_json::json!(r.says), serde_json::json!(r.source.from));
                format!(
                    "{kind}\t{}\t{}\t{}\t{}",
                    word(says),
                    r.name,
                    word(from),
                    r.reason
                )
            };
            Ok(p.rules().map(line).collect::<Vec<_>>().join("\n"))
        }
        _ => Err(Problems(vec![HELP.into()])),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args_os()
        .skip(1)
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    match run(&args) {
        Ok(s) => {
            println!("{s}");
            ExitCode::SUCCESS
        }
        Err(p) => {
            eprintln!("{p}");
            ExitCode::FAILURE
        }
    }
}
