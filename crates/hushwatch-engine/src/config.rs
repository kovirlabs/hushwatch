//! The configuration file.

use serde::Deserialize;
use std::path::{Path, PathBuf};

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Input {
    pub path: PathBuf,
    /// A name `tw-ingest` knows, such as `wazuh-alerts` or `flowlanes`.
    pub format: String,
    /// Give back the disk space of lines that are done with. Only for files
    /// nobody else reads.
    #[serde(default)]
    pub consume: bool,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Index {
    /// Such as `https://hushwatch-index:9200`.
    pub url: String,
    pub user: String,
    /// File that holds the password.
    pub password_file: PathBuf,
    /// Certificate of the authority that signed the index's certificate.
    pub ca_file: PathBuf,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Folder for the places reached in each input.
    pub state: PathBuf,
    /// Pin each stage to a core of its own. Off by default: on a shared
    /// machine it would take the cores from others.
    #[serde(default)]
    pub pin: bool,
    /// After a restart, read this much again, so that the windows fill up
    /// before new events arrive. Should be at least the longest window.
    #[serde(default = "replay")]
    pub replay_secs: u64,
    pub index: Index,
    #[serde(rename = "input")]
    pub inputs: Vec<Input>,
    /// Thresholds and lists; see `tw_rules::Config`.
    #[serde(default)]
    pub rules: tw_rules::Config,
}

fn replay() -> u64 {
    900
}

impl Config {
    pub fn read(p: &Path) -> Result<Config, String> {
        let s = std::fs::read_to_string(p).map_err(|e| format!("{}: {e}", p.display()))?;
        let c: Config = toml::from_str(&s).map_err(|e| format!("{}: {e}", p.display()))?;
        c.rules.check().map_err(|e| format!("[rules] {e}"))?;
        for i in &c.inputs {
            if tw_ingest::Format::from_name(&i.format).is_none() {
                return Err(format!("unknown input format {:?}", i.format));
            }
        }
        Ok(c)
    }
}
