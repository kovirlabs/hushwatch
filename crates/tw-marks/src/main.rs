//! The lists from the command line: to look at a list before it is used, and to
//! change the owner's own one.

use std::fs::File;
use std::path::Path;
use std::process::ExitCode;
use std::time::SystemTime;
use tw_marks::{List, Settings, Store, Verdict, Wanted};

const HELP: &str = "\
tw-marks check FORMAT FILE                  what is in a list, in numbers
tw-marks SETTINGS DIR take NAME FILE [anyway]
                                            puts a fetched list in place of the last good one;
                                            anyway: also if it is empty, or much smaller or larger
tw-marks SETTINGS DIR status                all lists, in numbers
tw-marks SETTINGS DIR add MARK WHO WHY [under] [days=N]
                                            a mark of a confirmed attack; under: also all names under it
tw-marks SETTINGS DIR remove MARK
tw-marks SETTINGS DIR list                  the marks added by hand

SETTINGS is a TOML file, or - for the defaults.
FORMAT: threatfox-csv threatfox-json urlhaus-csv feodo-csv sslbl-certificate-csv
        sslbl-address-csv sslbl-ja3-csv addresses urls
MARK:   192.0.2.1  192.0.2.1:8443  [2001:db8::1]:8443  example.com  http://example.com/x
        cert:SHA1-or-SHA256  ja3:MD5  ja4:...  file:MD5-SHA1-or-SHA256";

fn now() -> i64 {
    let t = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH);
    t.map_or(0, |t| i64::try_from(t.as_micros()).unwrap_or(i64::MAX))
}

fn open(p: &str) -> Result<File, String> {
    File::open(p).map_err(|e| format!("{p}: {e}"))
}

fn show(v: &impl serde::Serialize) -> Result<(), String> {
    let s = serde_json::to_string_pretty(v).map_err(|e| e.to_string())?;
    println!("{s}");
    Ok(())
}

fn check(format: &str, file: &str) -> Result<bool, String> {
    let format = serde_json::from_value(format.into()).map_err(|_| "no such format")?;
    let name = "checked".to_string();
    let set = Settings {
        lists: vec![List { name, format }],
        ..Settings::default()
    };
    let r = tw_marks::check(&set, open(file)?, now())?;
    show(&r)?;
    Ok(true)
}

fn run(args: &[&str]) -> Result<bool, String> {
    let (settings, dir, rest) = match args {
        ["check", format, file] => return check(format, file),
        [settings, dir, rest @ ..] => (*settings, *dir, rest),
        _ => return Err(HELP.into()),
    };
    let set = if settings == "-" {
        Settings::default()
    } else {
        let s = std::fs::read_to_string(settings).map_err(|e| format!("{settings}: {e}"))?;
        toml::from_str(&s).map_err(|e| format!("{settings}: {e}"))?
    };
    let store = Store::open(Path::new(dir), set)?;
    match rest {
        ["take", name, file, more @ ..] if matches!(more, [] | ["anyway"]) => {
            let o = store.offer(name, open(file)?, now(), !more.is_empty())?;
            show(&o)?;
            Ok(!matches!(o.verdict, Verdict::Refused(_)))
        }
        ["status"] => show(&store.load(now()).status(now())).map(|()| true),
        ["add", mark, by, why, more @ ..] => {
            let mut w = Wanted {
                mark,
                by,
                why,
                ..Wanted::default()
            };
            for m in more {
                match m.strip_prefix("days=").map(str::parse::<u32>) {
                    Some(Ok(d)) if d > 0 => {
                        w.until = Some(now() / 1_000_000 + i64::from(d) * 86_400);
                    }
                    None if *m == "under" => w.under = true,
                    _ => return Err(format!("not understood: {m}")),
                }
            }
            let (new, old) = store.add(w, now())?;
            show(&new)?;
            if old.is_some() {
                eprintln!("It replaces the entry that was there.");
            }
            Ok(true)
        }
        ["remove", mark] => match store.remove(mark)? {
            Some(e) => show(&e).map(|()| true),
            None => Err("it is not on the list".into()),
        },
        ["list"] => show(&store.entries()?).map(|()| true),
        _ => Err(HELP.into()),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match run(&args) {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::from(2),
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}
