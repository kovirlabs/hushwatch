//! Thresholds and lists, with their defaults. A TOML file may set any of
//! them; a name it gets wrong is an error.
//!
//! The defaults are starting points chosen by reasoning, not from measured
//! traffic; the D3 gate (two weeks of real traffic) is there to correct
//! them.

use ipnet::IpNet;
use serde::Deserialize;

/// A year.
const MAX_SECS: i64 = 366 * 86_400;

#[derive(Clone, Copy, Debug, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Threshold {
    /// Fires at this many different values.
    pub threshold: usize,
    pub window_secs: i64,
}

#[derive(Clone, Debug, Default, PartialEq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Canary {
    /// Accounts nobody uses.
    pub accounts: Vec<String>,
    /// Host names nobody looks up.
    pub domains: Vec<String>,
    /// DNS servers that pass questions on. When one asks for a canary name,
    /// somebody asked it first, and is reported instead. Only for a server
    /// whose clients can be seen; otherwise its question is the only trace.
    pub resolvers: Vec<IpNet>,
    /// Wazuh rules that stand for a canary (a gateway's honeypot, say).
    pub wazuh_rules: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Limits {
    /// Entities each window follows at once.
    pub max_entities: usize,
    /// Different values each window keeps per entity.
    pub max_values: usize,
    /// Different values each window keeps for all entities together.
    pub max_total_values: usize,
    /// Largest event kept whole as evidence; of a larger one the start.
    pub max_event_bytes: usize,
    /// Evidence each window keeps for all entities together. Without room
    /// events still count, but are not shown. For events that come late there
    /// is up to two thirds of this and of `max_total_values` on top.
    pub max_evidence_bytes: usize,
    /// Connections remembered, to tell a second report from a new one.
    pub max_connections: usize,
    /// Reports that wait for one of the question. Without room the oldest is
    /// judged at once.
    pub max_waiting: usize,
}

#[derive(Clone, Debug, PartialEq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Config {
    /// Networks that count as inside.
    pub internal: Vec<IpNet>,
    /// Sources no rule looks at: scanners and monitoring of your own.
    pub ignore_sources: Vec<IpNet>,
    pub canary: Canary,
    pub spraying: Threshold,
    pub stuffing: Threshold,
    pub host_sweep: Threshold,
    /// Count outside hosts too.
    pub host_sweep_external: bool,
    pub port_sweep: Threshold,
    /// Traffic from a server's port to a client's looks like an answer. When
    /// nobody was seen to ask, it is counted by itself: many hosts at one port
    /// against the threshold of `host_sweep`, and many hosts or ports of any
    /// kind against this many times the thresholds. Raise it if the sensor or
    /// the gateway sees only one direction of much of the traffic.
    pub unasked_factor: usize,
    /// How long to wait for a report of the question, in seconds.
    pub unasked_wait_secs: i64,
    /// Wazuh rule groups that mean one failed sign-in. Groups of rules that
    /// already sum several failures would count them twice.
    pub failed_sign_in_groups: Vec<String>,
    /// Events dated further ahead of the clock than this are counted as
    /// `clock_ahead`: the clock of what sent them is wrong, or they are
    /// forged. They are looked at all the same, but at a believable time.
    pub max_ahead_secs: i64,
    /// How long the same finding stays quiet, unless it doubles.
    pub quiet_secs: i64,
    /// Original events attached to a detection.
    pub evidence_max: usize,
    pub limits: Limits,
    /// Signature hits of Suricata and others; see its own settings.
    pub signatures: crate::signatures::Settings,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            max_entities: 10_000,
            max_values: 1_000,
            max_total_values: 100_000,
            max_event_bytes: 8 << 10,
            max_evidence_bytes: 24 << 20,
            max_connections: 100_000,
            max_waiting: 4_000,
        }
    }
}

impl Default for Config {
    fn default() -> Self {
        let nets = [
            "10.0.0.0/8",
            "172.16.0.0/12",
            "192.168.0.0/16",
            "fc00::/7",
            "fe80::/10",
        ];
        let t = |threshold, window_secs| Threshold {
            threshold,
            window_secs,
        };
        Config {
            internal: nets.iter().filter_map(|n| n.parse().ok()).collect(),
            ignore_sources: vec![],
            canary: Canary::default(),
            spraying: t(8, 600),
            stuffing: t(8, 600),
            host_sweep: t(40, 60),
            host_sweep_external: false,
            port_sweep: t(40, 60),
            unasked_factor: 4,
            unasked_wait_secs: 60,
            failed_sign_in_groups: [
                "authentication_failed",
                "invalid_login",
                "win_authentication_failed",
            ]
            .map(String::from)
            .to_vec(),
            max_ahead_secs: 300,
            quiet_secs: 600,
            evidence_max: 20,
            limits: Limits::default(),
            signatures: Default::default(),
        }
    }
}

impl Config {
    pub fn parse(s: &str) -> Result<Config, String> {
        let c: Config = toml::from_str(s).map_err(|e| e.to_string())?;
        c.check()?;
        Ok(c)
    }

    /// Whether the numbers make sense together.
    pub fn check(&self) -> Result<(), String> {
        let c = self;
        for (name, t) in [
            ("spraying", c.spraying),
            ("stuffing", c.stuffing),
            ("host_sweep", c.host_sweep),
            ("port_sweep", c.port_sweep),
        ] {
            if t.threshold < 2 || !(1..=MAX_SECS).contains(&t.window_secs) {
                return Err(format!(
                    "[{name}] needs a threshold of 2 or more and a window of 1 to {MAX_SECS} s"
                ));
            }
            // Otherwise the rule could never fire.
            if t.threshold > c.limits.max_values.min(c.limits.max_total_values) {
                return Err(format!(
                    "[{name}] threshold is above limits.max_values or max_total_values"
                ));
            }
        }
        if !(0..=MAX_SECS).contains(&c.max_ahead_secs) || !(0..=MAX_SECS).contains(&c.quiet_secs) {
            return Err(format!(
                "max_ahead_secs and quiet_secs must be 0 to {MAX_SECS}"
            ));
        }
        if c.unasked_factor < 1 || !(0..=MAX_SECS).contains(&c.unasked_wait_secs) {
            return Err(format!(
                "unasked_factor must be 1 or more, unasked_wait_secs 0 to {MAX_SECS}"
            ));
        }
        if c.limits.max_entities < 2 {
            return Err("limits.max_entities must be 2 or more".into());
        }
        c.signatures.check()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn files() {
        assert_eq!(Config::parse("").unwrap(), Config::default());
        let c = Config::parse("quiet_secs = 5\n[canary]\naccounts = ['x']\n[spraying]\nthreshold = 3\nwindow_secs = 60\n").unwrap();
        assert_eq!(
            (c.quiet_secs, c.spraying.threshold, c.stuffing.threshold),
            (5, 3, 8)
        );
        for bad in [
            "typo = 1",
            "[spraying]\nthreshold = 3",
            "[spraying]\nthreshold = 1\nwindow_secs = 1",
            "[port_sweep]\nthreshold = 5000\nwindow_secs = 1",
        ] {
            assert!(Config::parse(bad).is_err(), "{bad}");
        }
    }
}
