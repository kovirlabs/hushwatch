//! Generated alerts, the same for the same number. Only documentation
//! addresses and made-up names.

use serde_json::{Value, json};
use std::fs::File;
use std::io::{BufRead, BufReader, BufWriter, Write};
use std::path::{Path, PathBuf};

/// 2026-12-01T00:00:00Z, in milliseconds.
pub const START: i64 = 1_796_083_200_000;
pub const DAYS: i64 = 10;
pub const SPAN: i64 = DAYS * 86_400_000;

/// SplitMix64: small, fast and the same everywhere.
pub struct Rng(pub u64);

impl Rng {
    pub fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
    pub fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
    /// Small numbers much more often than large ones, as names and
    /// addresses are in real logs.
    pub fn skewed(&mut self, n: u64) -> u64 {
        let u = self.below(1 << 20) as f64 / (1u64 << 20) as f64;
        ((n as f64).powf(u) - 1.0) as u64
    }
}

pub fn time(ms: i64) -> String {
    let t = jiff::Timestamp::from_millisecond(ms).unwrap_or_default();
    t.strftime("%Y-%m-%dT%H:%M:%S%.3f+0000").to_string()
}

struct Rule {
    id: &'static str,
    level: u64,
    text: &'static str,
    groups: &'static [&'static str],
    technique: Option<(&'static str, &'static str, &'static str)>,
}

const fn rule(
    id: &'static str,
    level: u64,
    text: &'static str,
    groups: &'static [&'static str],
    technique: Option<(&'static str, &'static str, &'static str)>,
) -> Rule {
    Rule {
        id,
        level,
        text,
        groups,
        technique,
    }
}

const FORCE: Option<(&str, &str, &str)> = Some(("T1110", "Brute Force", "Credential Access"));
const VALID: Option<(&str, &str, &str)> = Some(("T1078", "Valid Accounts", "Persistence"));

const RULES: [Rule; 9] = [
    rule(
        "900001",
        5,
        "Sign-in failed for an unknown account",
        &["syslog", "sshd", "authentication_failed"],
        FORCE,
    ),
    rule(
        "900002",
        3,
        "Sign-in succeeded",
        &["syslog", "sshd", "authentication_success"],
        VALID,
    ),
    rule(
        "900003",
        5,
        "Firewall blocked a connection",
        &["gateway", "firewall"],
        None,
    ),
    rule(
        "900004",
        3,
        "Client joined the wireless network",
        &["gateway", "wireless"],
        None,
    ),
    rule(
        "900005",
        10,
        "Many sign-in failures from one source",
        &["syslog", "sshd", "authentication_failures"],
        FORCE,
    ),
    rule(
        "900006",
        5,
        "Web server refused a request",
        &["web", "accesslog", "attack"],
        Some((
            "T1190",
            "Exploit Public-Facing Application",
            "Initial Access",
        )),
    ),
    rule(
        "900007",
        7,
        "Settings of the gateway changed",
        &["gateway", "config_changed"],
        None,
    ),
    rule("900008", 3, "Package installed", &["syslog", "dpkg"], None),
    rule(
        "900009",
        12,
        "Intrusion signature matched",
        &["gateway", "ids", "attack"],
        Some(("T1595", "Active Scanning", "Reconnaissance")),
    ),
];

/// One alert as a manager writes it. Every alert has a time of its own, so
/// a sorted list has only one right order.
pub fn alert(i: u64, n: u64) -> Value {
    let mut r = Rng(i.wrapping_mul(0x2545_f491_4f6c_dd1d) ^ 0x6875_7368);
    let ms = START + (i as i128 * SPAN as i128 / n as i128) as i64;
    let k = match r.below(1000) {
        0..300 => 0,
        300..520 => 1,
        520..760 => 2,
        760..880 => 3,
        880..920 => 4,
        920..970 => 5,
        970..980 => 6,
        980..998 => 7,
        _ => 8,
    };
    let rule = &RULES[k];
    let agent = 1 + r.skewed(40);
    let a = r.skewed(5000);
    let src = format!(
        "{}.{}",
        ["198.51.100", "203.0.113", "192.0.2"][(a % 3) as usize],
        a / 3 % 254 + 1
    );
    let src = if a >= 762 {
        format!("2001:db8::{a:x}")
    } else {
        src
    };
    let user = format!("user{}", r.skewed(800));
    let port = 1024 + r.below(60000);
    let host = format!("host-{agent:02}");
    let log = match k {
        0 | 4 => format!(
            "sshd[{}]: Failed password for invalid user {user} from {src} port {port} ssh2",
            r.below(60000)
        ),
        1 => format!(
            "sshd[{}]: Accepted publickey for {user} from {src} port {port} ssh2",
            r.below(60000)
        ),
        5 => format!(
            "{src} - - \"GET /item/{}?q=%27 HTTP/1.1\" 403 {}",
            r.below(100_000),
            r.below(9000)
        ),
        _ => format!(
            "{}: {} client={src} port={port} session={:016x}",
            rule.groups[1],
            rule.text,
            r.next()
        ),
    };
    let mut v = json!({
        "timestamp": time(ms),
        "rule": {"level": rule.level, "description": rule.text, "id": rule.id, "firedtimes": r.below(500) + 1,
            "mail": rule.level >= 12, "groups": rule.groups, "pci_dss": ["10.2.4", "10.2.5"], "gdpr": ["IV_35.7.d"]},
        "agent": {"id": format!("{agent:03}"), "name": host, "ip": format!("192.0.2.{agent}")},
        "manager": {"name": "manager"},
        "id": format!("{}.{i}", ms / 1000),
        "full_log": log,
        "decoder": {"name": rule.groups[1]},
        "data": {"srcip": src, "srcuser": user, "srcport": port.to_string(), "dstport": (["22", "443", "80", "53"][r.below(4) as usize])},
        "location": "/var/log/syslog"
    });
    if let Some((id, technique, tactic)) = rule.technique {
        v["rule"]["mitre"] = json!({"id": [id], "technique": [technique], "tactic": [tactic]});
    }
    v
}

/// The two lines Filebeat's Wazuh module sends for an alert.
fn lines(i: u64, n: u64, prefix: &str) -> String {
    let a = alert(i, n);
    let action =
        json!({"create": {"_index": "filebeat-7.10.2-2026.12.01", "pipeline": crate::PIPELINE}});
    let doc = json!({
        "@timestamp": "2026-12-01T00:00:00.000Z",
        "message": a.to_string(),
        "event": {"module": "wazuh", "dataset": "wazuh.alerts"},
        "service": {"type": "wazuh"},
        "ecs": {"version": "1.6.0"},
        "log": {"offset": i * 1000, "file": {"path": "/var/ossec/logs/alerts/alerts.json"}},
        "fileset": {"name": "alerts"},
        "input": {"type": "log"},
        "host": {"name": "manager"},
        "fields": {"index_prefix": prefix}
    });
    format!("{action}\n{doc}\n")
}

pub fn path(dir: &Path, n: u64) -> PathBuf {
    dir.join(format!("alerts-v1-{n}.ndjson"))
}

/// Writes the bulk bodies of `n` alerts, unless they are there.
pub fn make(dir: &Path, n: u64) -> std::io::Result<PathBuf> {
    let p = path(dir, n);
    if p.exists() {
        return Ok(p);
    }
    std::fs::create_dir_all(dir)?;
    let part = p.with_extension("part");
    let mut f = BufWriter::with_capacity(1 << 20, File::create(&part)?);
    for i in 0..n {
        f.write_all(lines(i, n, "wazuh-alerts-4.x-").as_bytes())?;
    }
    f.into_inner().map_err(|e| e.into_error())?.sync_all()?;
    std::fs::rename(part, &p)?;
    Ok(p)
}

/// Bulk bodies in Filebeat's own size, for the archive indices, so that
/// they do not change what the searches find.
pub fn small_bulks(count: u64) -> Vec<String> {
    (0..count)
        .map(|b| {
            (0..50)
                .map(|i| lines(b * 50 + i, count * 50, "wazuh-archives-4.x-"))
                .collect()
        })
        .collect()
}

/// Reads the next bulk body of `docs` alerts.
pub fn next(f: &mut BufReader<File>, docs: usize) -> std::io::Result<(String, usize)> {
    let mut s = String::with_capacity(docs * 2500);
    for i in 0..docs {
        if f.read_line(&mut s)? == 0 {
            return Ok((s, i));
        }
        f.read_line(&mut s)?;
    }
    Ok((s, docs))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_same_every_time_and_in_order() {
        assert_eq!(alert(7, 1000), alert(7, 1000));
        let t: Vec<String> = (0..1000)
            .map(|i| alert(i, 1000)["timestamp"].to_string())
            .collect();
        assert!(t.windows(2).all(|w| w[0] < w[1]));
    }

    #[test]
    fn only_documentation_addresses() {
        for i in 0..5000 {
            let a = alert(i, 5000);
            let s = a["data"]["srcip"].as_str().unwrap();
            assert!(
                ["198.51.100.", "203.0.113.", "192.0.2.", "2001:db8::"]
                    .iter()
                    .any(|p| s.starts_with(p)),
                "{s}"
            );
        }
    }
}
