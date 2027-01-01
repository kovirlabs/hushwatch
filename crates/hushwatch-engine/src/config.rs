//! The configuration file.

use crate::catalogue::Settings;
use serde::Deserialize;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tw_ingest::Format;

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
    /// Longer lines are counted as malformed. A parsed line takes many times
    /// its size in memory, so set it low for a source that is not trusted.
    pub max_line_bytes: Option<usize>,
    /// Name of what writes it. Inputs with the same name are one source: it is
    /// alive while any of them grows. Default: the path.
    pub source: Option<String>,
    /// Report the source when nothing new comes for this long; 0 is never. If
    /// its inputs differ, the shortest counts. The default depends on the
    /// format; see [`usual_silence`].
    pub silent_secs: Option<u64>,
}

/// How long a source of this format can be silent before something is wrong,
/// or `None` if it may be silent for ever.
fn usual_silence(f: Format) -> Option<u64> {
    match f {
        // Suricata writes `stats` every 8 seconds.
        Format::SuricataEve => Some(300),
        // Written every 5 minutes, also when the network is quiet.
        Format::ZeekStats | Format::ZeekCaptureLoss => Some(900),
        // Busy on any network that is in use. For Zeek, add its `stats` log
        // under the same source name to tell a quiet network from a dead tool.
        Format::ZeekConn | Format::Flowlanes => Some(900),
        // Only alerts, and at night there may be few.
        Format::WazuhAlerts => Some(6 * 3600),
        Format::ZeekDns
        | Format::ZeekSsl
        | Format::ZeekHttp
        | Format::ZeekSsh
        | Format::ZeekX509
        | Format::ZeekDhcp
        | Format::Opencanary
        // A decoy that nobody touches is silent. The kit tells itself when one is
        // gone.
        | Format::Decoys => None,
    }
}

impl Input {
    pub fn source_name(&self) -> String {
        let path = || self.path.display().to_string();
        self.source.clone().unwrap_or_else(path)
    }

    pub fn silent_after(&self) -> Option<Duration> {
        let usual = || Format::from_name(&self.format).and_then(usual_silence);
        let secs = self.silent_secs.or_else(usual)?;
        (secs > 0).then_some(Duration::from_secs(secs))
    }

    /// Whether it gets a line for each connection.
    pub fn records_connections(&self) -> bool {
        matches!(&*self.format, "zeek-conn" | "flowlanes")
    }

    /// Whether the capture tool that writes it says there how many packets it saw.
    pub fn counts_packets(&self) -> bool {
        matches!(&*self.format, "zeek-stats" | "suricata-eve")
    }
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

/// Where to ask for a block. What comes of it is not up to the engine.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Respond {
    /// The socket of `tw-respond`.
    pub socket: PathBuf,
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
    /// Files of alerts that were not read while the engine was stopped, or
    /// behind, are read later if they are at most this many days older than the
    /// current one. 0 reads none, and only counts them.
    #[serde(default = "catch_up")]
    pub catch_up_days: u32,
    /// After a start, wait this long before calling a source silent, so that
    /// what has piled up can be read first.
    #[serde(default = "grace")]
    pub silence_grace_secs: u64,
    pub index: Index,
    #[serde(rename = "input")]
    pub inputs: Vec<Input>,
    /// Thresholds and lists; see `tw_rules::Config`.
    #[serde(default)]
    pub rules: tw_rules::Config,
    /// New and rare messages; see [`Settings`].
    #[serde(default)]
    pub templates: Settings,
    /// Which devices are on the network; see [`tw_device::Settings`].
    #[serde(default)]
    pub devices: tw_device::Settings,
    /// Behaviour over time; see [`tw_signal::Settings`].
    #[serde(default)]
    pub series: tw_signal::Settings,
    /// Without it nobody is asked anything.
    #[serde(default)]
    pub respond: Option<Respond>,
    /// Regular contacts with somebody outside; see [`crate::rhythms`].
    #[serde(default)]
    pub rhythms: crate::rhythms::Settings,
    /// A level for each host, Quiet, Watch or Act; see [`crate::reflex`]. Log only.
    #[serde(default)]
    pub reflex: crate::reflex::Settings,
    /// What a kind of device does not do; see [`crate::profiles`]. Log only.
    #[serde(default)]
    pub profiles: crate::profiles::Settings,
    /// Lists of known bad marks; see [`crate::lists`]. Log only.
    #[serde(default)]
    pub lists: crate::lists::Settings,
    /// What was expected and did not come; see [`tw_signal::Absence`]. It needs
    /// the series.
    #[serde(default)]
    pub absence: tw_signal::Absence,
    /// Devices that do not take part in the ordinary noise of the network; see
    /// [`tw_signal::QuietDevices`]. Off by default, and only with the series and with
    /// what is missed.
    #[serde(default)]
    pub quiet_devices: tw_signal::QuietDevices,
    /// What is sent to the outside day after day. Also only with the series.
    #[serde(default)]
    pub slow: tw_signal::Slow,
    /// Whether a device is still what it was; see [`crate::habits`]. Off by default, and
    /// only with the series.
    #[serde(
        default = "crate::habits::off",
        deserialize_with = "crate::habits::read"
    )]
    pub habits: tw_signal::Habits,
}

fn replay() -> u64 {
    900
}

fn catch_up() -> u32 {
    crate::tail::CATCH_UP
}

fn grace() -> u64 {
    300
}

impl Config {
    pub fn read(p: &Path) -> Result<Config, String> {
        let s = std::fs::read_to_string(p).map_err(|e| format!("{}: {e}", p.display()))?;
        let mut c: Config = toml::from_str(&s).map_err(|e| format!("{}: {e}", p.display()))?;
        c.rules.check().map_err(|e| format!("[rules] {e}"))?;
        c.templates
            .check()
            .map_err(|e| format!("[templates] {e}"))?;
        c.devices.check().map_err(|e| format!("[devices] {e}"))?;
        c.series.check().map_err(|e| format!("[series] {e}"))?;
        c.rhythms.check().map_err(|e| format!("[rhythms] {e}"))?;
        c.reflex.check().map_err(|e| format!("[reflex] {e}"))?;
        c.profiles.check().map_err(|e| format!("[profiles] {e}"))?;
        c.lists.check().map_err(|e| format!("[lists] {e}"))?;
        c.absence.check().map_err(|e| format!("[absence] {e}"))?;
        (c.quiet_devices.check(&c.series, c.absence.enabled))
            .map_err(|e| format!("[quiet_devices] {e}"))?;
        // The series note what they need.
        c.series.quiet = c.quiet_devices.clone();
        c.slow.check().map_err(|e| format!("[slow] {e}"))?;
        c.habits.check().map_err(|e| format!("[habits] {e}"))?;
        crate::habits::fits(&c.habits, &c.series).map_err(|e| format!("[habits] {e}"))?;
        for i in &c.inputs {
            if Format::from_name(&i.format).is_none() {
                return Err(format!("unknown input format {:?}", i.format));
            }
        }
        let formats: Vec<Format> = (c.inputs.iter())
            .filter_map(|i| Format::from_name(&i.format))
            .collect();
        (c.profiles.fits(c.devices.enabled, &formats)).map_err(|e| format!("[profiles] {e}"))?;
        Ok(c)
    }
}
