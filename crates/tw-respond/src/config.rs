//! The settings. They are read once, at the start, from one file that this
//! program cannot write. No request, no variable of the environment and no
//! command changes them.

use crate::planted::Planted;
use ipnet::IpNet;
use serde::Deserialize;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Mode {
    /// Requests are only written down.
    Off,
    /// Everything is decided and written down as if it were done, and the
    /// firewall is not asked anything.
    #[default]
    DryRun,
    Live,
}

impl Mode {
    pub fn name(self) -> &'static str {
        match self {
            Mode::Off => "off",
            Mode::DryRun => "dry-run",
            Mode::Live => "live",
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Crowdsec {
    /// Of its local API, such as `http://127.0.0.1:8080`.
    pub url: String,
    /// Its own machine account: `cscli machines add tw-respond`.
    pub machine: String,
    pub password_file: PathBuf,
    /// Certificate of the authority that signed the API's, for `https`.
    #[serde(default)]
    pub ca_file: Option<PathBuf>,
    /// Or the API's own certificate; see [`crate::pin`].
    #[serde(default)]
    pub certificate_file: Option<PathBuf>,
    /// Allow `http` to another machine. The password then goes over the
    /// network for all to read; fine only where nobody else is.
    #[serde(default)]
    pub plain_http: bool,
    /// Has to be `true` as well before anything is blocked here.
    #[serde(default)]
    pub live: bool,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Unifi {
    /// Up to and with `/proxy/network/integration`.
    pub url: String,
    /// Numbers of the site, of the list this program owns, and of the policy
    /// made by hand that blocks what is in the list.
    pub site: String,
    pub list: String,
    pub policy: String,
    pub key_file: PathBuf,
    /// The console's own certificate, which it usually signed itself: only
    /// whoever holds its key is trusted, whatever name is in it.
    #[serde(default)]
    pub certificate_file: Option<PathBuf>,
    /// Or the certificate of the authority that signed it.
    #[serde(default)]
    pub ca_file: Option<PathBuf>,
    /// The entry that stays in the list, which must not be empty. An address
    /// nobody has.
    #[serde(default = "placeholder")]
    pub placeholder: Ipv4Addr,
    /// Has to be `true` as well before anything is changed here.
    #[serde(default)]
    pub live: bool,
}

fn placeholder() -> Ipv4Addr {
    Ipv4Addr::new(192, 0, 2, 1)
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Lab {
    /// Let addresses for documentation pass, for a test network that has them.
    pub documentation_addresses: bool,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default)]
    pub mode: Mode,
    /// Folder for the record of actions and the logs.
    pub state: PathBuf,
    /// Where the engine asks.
    pub socket: PathBuf,
    /// File with what is never touched; see [`crate::never`].
    pub never_touch: PathBuf,
    /// Your own addresses on the internet, or networks. Needed for `live`.
    #[serde(default, deserialize_with = "nets")]
    pub own_public: Vec<IpNet>,
    /// Account names planted for an intruder to find. Only a sign-in at a
    /// canary with one of them leads to anything; without them nothing does.
    #[serde(default)]
    pub planted_names: Planted,
    /// How long the first block lasts, and one after it. They can be made
    /// shorter, not longer.
    #[serde(default = "first")]
    pub first_secs: i64,
    #[serde(default = "repeat")]
    pub repeat_secs: i64,
    #[serde(default)]
    pub crowdsec: Option<Crowdsec>,
    #[serde(default)]
    pub unifi: Option<Unifi>,
    #[serde(default)]
    pub lab: Lab,
}

/// Addresses and networks, both as a network.
fn nets<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<IpNet>, D::Error> {
    let read = |s: &String| {
        let one = s.parse::<IpAddr>().map(IpNet::from).ok();
        let bad = || serde::de::Error::custom(format!("{s:?} is no address and no network"));
        one.or_else(|| s.parse().ok()).ok_or_else(bad)
    };
    Vec::<String>::deserialize(d)?.iter().map(read).collect()
}

const HOUR: i64 = 3600;

fn first() -> i64 {
    HOUR
}

fn repeat() -> i64 {
    24 * HOUR
}

impl Config {
    pub fn parse(s: &str) -> Result<Config, String> {
        // Not the line itself, which may hold a planted name.
        let c: Config = toml::from_str(s).map_err(|e| {
            let line = e.span().map_or(0, |r| s[..r.start].lines().count().max(1));
            format!("near line {line}: {}", e.message())
        })?;
        if !(1..=HOUR).contains(&c.first_secs) {
            return Err("first_secs must be 1 to 3600 (an hour)".into());
        }
        if !(1..=24 * HOUR).contains(&c.repeat_secs) {
            return Err("repeat_secs must be 1 to 86400 (a day)".into());
        }
        if c.crowdsec.is_some() && c.unifi.is_some() {
            return Err("set [crowdsec] or [unifi], not both".into());
        }
        if c.mode == Mode::Live {
            let ready = match (&c.crowdsec, &c.unifi) {
                (Some(x), _) if !x.live => Err("live = true below [crowdsec]"),
                (_, Some(x)) if !x.live => Err("live = true below [unifi]"),
                (None, None) => Err("a firewall: [crowdsec] or [unifi]"),
                _ => Ok(()),
            };
            ready.map_err(|e| format!("mode = \"live\" also needs {e}"))?;
            if c.own_public.is_empty() {
                return Err("mode = \"live\" also needs own_public, your own addresses on the internet, so that you are not blocked yourself".into());
            }
        }
        Ok(c)
    }

    pub fn read(p: &Path) -> Result<Config, String> {
        use std::os::unix::fs::PermissionsExt;
        let named = |e: String| format!("{}: {e}", p.display());
        let m = std::fs::metadata(p).map_err(|e| named(e.to_string()))?;
        if m.permissions().mode() & 0o022 != 0 {
            return Err(named(
                "others can write to it, so it does not say what you want: chmod go-w".into(),
            ));
        }
        let s = std::fs::read_to_string(p).map_err(|e| named(e.to_string()))?;
        Config::parse(&s).map_err(named)
    }
}

/// Only the folder of the record, from settings that [`Config::read`] refuses.
/// For `stop` alone: it notes there that everything is to stand still, which
/// no mistake in the settings may prevent. Nothing else is taken from them.
pub fn only_state(p: &Path) -> Option<PathBuf> {
    let b = std::fs::read(p).ok()?;
    let s = String::from_utf8_lossy(&b);
    let named = |t: toml::Table| Some(PathBuf::from(t.get("state")?.as_str()?));
    if let Ok(t) = s.parse::<toml::Table>() {
        return named(t);
    }
    // Not even the form is right: line by line, above the first part.
    let top = s.lines().take_while(|l| !l.trim_start().starts_with('['));
    let mut all: Vec<PathBuf> = top.filter_map(|l| named(l.parse().ok()?)).collect();
    all.dedup();
    // Two that differ are none.
    if all.len() == 1 { all.pop() } else { None }
}

/// A password or key from a file.
pub fn secret(p: &Path) -> Result<String, String> {
    let s = std::fs::read_to_string(p).map_err(|e| format!("{}: {e}", p.display()))?;
    let s = s.trim().to_string();
    let odd = |c: char| c.is_control() || !c.is_ascii();
    if s.is_empty() || s.contains(odd) {
        return Err(format!("{} holds no password or key", p.display()));
    }
    Ok(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: &str = "state = '/s'\nsocket = '/k'\nnever_touch = '/n'\n";
    const OWN: &str = "own_public = ['9.9.9.9/32']\n";
    const CS: &str =
        "[crowdsec]\nurl = 'http://127.0.0.1:1'\nmachine = 'm'\npassword_file = '/p'\n";

    #[test]
    fn dry_run_unless_said_otherwise() {
        assert_eq!(Config::parse(BASE).unwrap().mode, Mode::DryRun);
        assert_eq!(
            Config::parse(&format!("{BASE}{CS}live = true\n"))
                .unwrap()
                .mode,
            Mode::DryRun
        );
    }

    #[test]
    fn live_needs_every_setting() {
        let live = "mode = 'live'\n";
        let ok = |s: String| Config::parse(&s).is_ok();
        assert!(ok(format!("{live}{BASE}{OWN}{CS}live = true\n")));
        assert!(!ok(format!("{live}{BASE}{OWN}{CS}")));
        assert!(!ok(format!("{live}{BASE}{CS}live = true\n")));
        assert!(!ok(format!("{live}{BASE}{OWN}")));
        let unifi =
            "[unifi]\nurl = 'https://x'\nsite = 's'\nlist = 'l'\npolicy = 'p'\nkey_file = '/k'\n";
        assert!(!ok(format!("{live}{BASE}{OWN}{unifi}")));
        assert!(ok(format!("{live}{BASE}{OWN}{unifi}live = true\n")));
    }

    #[test]
    fn a_mistake_does_not_show_a_planted_name() {
        for bad in [
            "planted_names = 'svc-tape'",
            "planted_names = ['svc-tape', 'svc tape']",
            "planted_names = ['svc-tape', 5]",
            "planted_names = [svc-tape]",
            "planted_names = ['svc-tape'",
            "planted_names = ['svc-tape']\nplanted_names = ['svc-tape']",
        ] {
            let e = Config::parse(&format!("{bad}\n{BASE}")).unwrap_err();
            assert!(!e.contains("tape") && e.contains("line"), "{e}");
        }
        let c = Config::parse(&format!("planted_names = ['svc-tape']\n{BASE}")).unwrap();
        assert!(c.planted_names.has("svc-tape") && !format!("{c:?}").contains("tape"));
    }

    #[test]
    fn the_folder_alone() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("c");
        let of = |s: &str| {
            std::fs::write(&p, s).unwrap();
            only_state(&p)
        };
        let is = Some(PathBuf::from("/s"));
        assert_eq!(of("typo = 1\nstate = '/s'\n"), is);
        assert_eq!(of("mode = 'live\n  state = \"/s\" # here\n[lab]\n"), is);
        assert_eq!(of("own_public = [\n'x'\nstate = '/s'\n"), is);
        for none in [
            "",
            "# state = '/s'\n",
            "state = 5\n",
            "state = '/s\n",
            "state = '/s'\nstate = '/t'\n",
            "[lab]\nstate = '/s'\n",
            "mode = 'live\n[lab]\nstate = '/s'\n",
        ] {
            assert_eq!(of(none), None, "{none}");
        }
        std::fs::remove_file(&p).unwrap();
        assert_eq!(only_state(&p), None);
    }

    #[test]
    fn a_block_cannot_be_set_to_last() {
        for bad in [
            "first_secs = 3601",
            "first_secs = 0",
            "repeat_secs = 86401",
            "repeat_secs = -1",
            "mode = 'LIVE'",
            "mode = 'on'",
            "typo = 1",
        ] {
            assert!(Config::parse(&format!("{bad}\n{BASE}")).is_err(), "{bad}");
        }
    }
}
