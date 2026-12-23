//! The built-in detections. Each says which rule fired, on what entity, how
//! much was seen against what threshold in what window, and shows the
//! original events. Nothing here acts on a detection.
//!
//! | Rule | Fires when | Confidence |
//! | --- | --- | --- |
//! | `canary` | someone reaches a canary service, or a canary account or name is used | high |
//! | `spraying` | one source fails to sign in to many accounts | medium |
//! | `stuffing` | one account fails to sign in from many sources | medium |
//! | `host_sweep` | an internal host reaches many hosts | medium |
//! | `port_sweep` | an internal host tries many ports of one host | medium |
//!
//! Time is the events' own, so the same input gives the same detections.

#![forbid(unsafe_code)]

mod config;

pub use config::Config;

use serde::Serialize;
use serde_json::Value;
use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use tw_event::{Event, Flow, Source, proto};
use tw_key::EntityId;
use tw_window::{Distinct, Lost};

const SECOND: i64 = 1_000_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Confidence {
    Medium,
    High,
}

/// One finding.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Detection {
    pub rule: &'static str,
    pub confidence: Confidence,
    /// What it is about, as `tw-key` writes entities.
    pub entity: String,
    /// Time of the event that made it fire, microseconds since 1970, UTC.
    pub ts_micros: i64,
    /// One sentence for a human.
    pub summary: String,
    /// What was counted.
    pub counted: &'static str,
    pub observed: usize,
    pub threshold: usize,
    pub window_secs: i64,
    /// The things counted, as many as `evidence_max`.
    pub values: Vec<String>,
    /// Original events, one per value.
    pub evidence: Vec<Value>,
}

/// What happened to the events, so that nothing goes missing unnoticed.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Stats {
    pub events: u64,
    /// Events no rule looks at, by reason.
    pub not_used: BTreeMap<&'static str, u64>,
    pub detections: BTreeMap<&'static str, u64>,
    /// The same finding again within its quiet time.
    pub repeats: BTreeMap<&'static str, u64>,
    /// Events a window could not count, by reason.
    pub window_losses: BTreeMap<&'static str, u64>,
}

type Window<K, V> = Distinct<K, V, Value>;

pub struct Rules {
    cfg: Config,
    spraying: Window<IpAddr, String>,
    stuffing: Window<String, IpAddr>,
    hosts: Window<IpAddr, IpAddr>,
    ports: Window<(IpAddr, IpAddr), (u8, u16)>,
    /// When each finding was last reported, and how large it was.
    reported: HashMap<(&'static str, String), (i64, usize)>,
    stats: Stats,
}

/// A finding before it is known to be new.
struct Found {
    rule: &'static str,
    confidence: Confidence,
    entity: String,
    summary: String,
    counted: &'static str,
    threshold: usize,
    window_secs: i64,
    values: Vec<String>,
    evidence: Vec<Value>,
    observed: usize,
}

fn text<'a>(v: &'a Value, path: &str) -> Option<&'a str> {
    path.split('.').try_fold(v, |v, k| v.get(k))?.as_str()
}

fn folded(a: IpAddr) -> IpAddr {
    match EntityId::address(a) {
        EntityId::Address(a) => a,
        _ => a,
    }
}

/// Where a sign-in came from. Many log lines name the client and not the
/// server, so they have no flow.
fn source_of(e: &Event) -> Option<IpAddr> {
    if let Some(f) = &e.flow {
        return Some(folded(f.src_ip));
    }
    ["data.srcip", "data.win.eventdata.ipAddress", "src_host"]
        .iter()
        .find_map(|p| text(&e.raw, p)?.parse().ok())
        .map(folded)
}

/// First port of the range clients take their own port from. Linux starts
/// at 32768; Windows and macOS at 49152.
const EPHEMERAL: u16 = 32768;

/// Whether this is a reply. IPFIX reports each direction as a flow of its
/// own, without saying who began. Then a low port talking to a client's
/// port is taken for the server, unless the flow is an unanswered opening
/// packet.
///
/// A scan sent from a low port and answered is taken for replies: that is a
/// known gap for flow records. Zeek and Suricata say who began.
fn is_reply(e: &Event, f: &Flow) -> bool {
    if e.source != Source::Flowlanes {
        return false;
    }
    if let Some(i) = f.icmp {
        // Echo reply and errors, not requests.
        return !matches!(i.icmp_type, 8 | 128);
    }
    let flags = e.raw["fields"]["tcpControlBits"].as_u64();
    if f.proto == proto::TCP && flags.is_some_and(|b| b & 0x12 == 0x02) {
        return false;
    }
    match (f.src_port, f.dst_port) {
        (Some(a), Some(b)) => (a < 1024 && b >= 1024) || (a < EPHEMERAL && b >= EPHEMERAL),
        _ => false,
    }
}

impl Rules {
    pub fn new(cfg: Config) -> Rules {
        let l = &cfg.limits;
        let (keys, values) = (l.max_entities, l.max_values);
        Rules {
            spraying: Distinct::new(cfg.spraying.window_secs * SECOND, keys, values),
            stuffing: Distinct::new(cfg.stuffing.window_secs * SECOND, keys, values),
            hosts: Distinct::new(cfg.host_sweep.window_secs * SECOND, keys, values),
            ports: Distinct::new(cfg.port_sweep.window_secs * SECOND, keys, values),
            reported: HashMap::new(),
            stats: Stats::default(),
            cfg,
        }
    }

    pub fn stats(&self) -> Stats {
        let mut s = self.stats.clone();
        for l in [
            self.spraying.lost,
            self.stuffing.lost,
            self.hosts.lost,
            self.ports.lost,
        ] {
            let Lost { late, values, keys } = l;
            for (k, n) in [("late", late), ("values", values), ("entities", keys)] {
                if n > 0 {
                    *s.window_losses.entry(k).or_default() += n;
                }
            }
        }
        s
    }

    /// Looks at one event.
    pub fn see(&mut self, e: &Event) -> Vec<Detection> {
        self.stats.events += 1;
        let Some(ts) = e.ts_micros else {
            return self.skip("no_time");
        };
        if let Some(a) = source_of(e)
            && self.cfg.ignore_sources.iter().any(|n| n.contains(&a))
        {
            return self.skip("ignored_source");
        }
        let mut found: Vec<Found> = Vec::new();
        let canary = self.canary(e);
        let failed = canary.is_none() && self.failed_sign_in(e);
        let looked = canary.is_some() || failed || self.is_connection(e);
        found.extend(canary);
        if failed && !self.sign_in(e, ts, &mut found) {
            return self.skip("sign_in_without_source_or_account");
        }
        if self.is_connection(e)
            && let Err(why) = self.recon(e, ts, &mut found)
        {
            return self.skip(why);
        }
        if !looked {
            return self.skip("not_relevant");
        }
        found
            .into_iter()
            .filter_map(|f| self.report(f, ts))
            .collect()
    }

    fn skip(&mut self, why: &'static str) -> Vec<Detection> {
        *self.stats.not_used.entry(why).or_default() += 1;
        vec![]
    }

    /// Reports a finding once per quiet time, or again when it has doubled.
    fn report(&mut self, f: Found, ts: i64) -> Option<Detection> {
        let key = (f.rule, f.entity.clone());
        let quiet = self.cfg.quiet_secs * SECOND;
        if let Some((at, n)) = self.reported.get(&key)
            && ts - at < quiet
            && f.observed < n * 2
        {
            *self.stats.repeats.entry(f.rule).or_default() += 1;
            return None;
        }
        if self.reported.len() >= self.cfg.limits.max_entities {
            self.reported.retain(|_, (at, _)| ts - *at < quiet);
        }
        self.reported.insert(key, (ts, f.observed));
        *self.stats.detections.entry(f.rule).or_default() += 1;
        Some(Detection {
            rule: f.rule,
            confidence: f.confidence,
            entity: f.entity,
            ts_micros: ts,
            summary: f.summary,
            counted: f.counted,
            observed: f.observed,
            threshold: f.threshold,
            window_secs: f.window_secs,
            values: f.values,
            evidence: f.evidence,
        })
    }

    // ---- 1: canary ----

    fn canary(&self, e: &Event) -> Option<Found> {
        let c = &self.cfg.canary;
        let what = if e.source == Source::Opencanary {
            // Types below 2000 are the program's own messages.
            let kind: i64 = e.kind.rsplit('.').next()?.parse().ok()?;
            (kind >= 2000).then(|| {
                let port = e.raw["dst_port"].as_i64().unwrap_or(-1);
                format!("canary {} on port {port}", e.host.as_deref().unwrap_or("?"))
            })
        } else {
            None
        };
        let account = || {
            let a = e.account.as_deref()?;
            let hit = c.accounts.iter().any(|x| x.eq_ignore_ascii_case(a));
            hit.then(|| format!("canary account {a}"))
        };
        let domain = || {
            let hit = |d: &String| c.domains.iter().any(|x| x.eq_ignore_ascii_case(d));
            let d = e.domains.iter().find(|d| hit(d))?;
            Some(format!("canary name {d}"))
        };
        let rule = || {
            let id = text(&e.raw, "rule.id").filter(|_| e.source == Source::Wazuh)?;
            let hit = c.wazuh_rules.iter().any(|x| x == id);
            hit.then(|| format!("canary rule {id}"))
        };
        let what = what.or_else(account).or_else(domain).or_else(rule)?;
        let who = match source_of(e) {
            Some(a) => EntityId::address(a).to_string(),
            None => EntityId::host(e.host.as_deref().unwrap_or("unknown"))?.to_string(),
        };
        Some(Found {
            rule: "canary",
            confidence: Confidence::High,
            summary: format!("{who} touched {what}"),
            entity: who,
            counted: "canary touches",
            threshold: 1,
            window_secs: 0,
            observed: 1,
            values: vec![what],
            evidence: vec![e.raw.clone()],
        })
    }

    // ---- 2: spraying and stuffing ----

    fn failed_sign_in(&self, e: &Event) -> bool {
        match e.source {
            Source::Wazuh => e.raw["rule"]["groups"].as_array().is_some_and(|g| {
                g.iter()
                    .filter_map(Value::as_str)
                    .any(|g| self.cfg.failed_sign_in_groups.iter().any(|x| x == g))
            }),
            Source::Zeek => e.kind == "ssh" && e.raw["auth_success"] == false,
            _ => false,
        }
    }

    /// Returns whether the event says enough to be counted.
    fn sign_in(&mut self, e: &Event, ts: i64, found: &mut Vec<Found>) -> bool {
        let account = e.account.as_deref().and_then(EntityId::account);
        let (Some(src), Some(EntityId::Account(account))) = (source_of(e), account) else {
            return false;
        };
        let max = self.cfg.evidence_max;
        let raw = || e.raw.clone();
        let t = self.cfg.spraying;
        let n = self.spraying.add(&src, ts, account.clone(), raw());
        if n >= t.threshold {
            let who = EntityId::address(src).to_string();
            let summary = format!(
                "{who} failed to sign in to {n} accounts in {} s",
                t.window_secs
            );
            let (values, evidence) = shown(&self.spraying, &src, max, |a| a.clone());
            found.push(Found {
                rule: "spraying",
                confidence: Confidence::Medium,
                entity: who,
                summary,
                counted: "accounts",
                threshold: t.threshold,
                window_secs: t.window_secs,
                observed: n,
                values,
                evidence,
            });
        }
        let t = self.cfg.stuffing;
        let n = self.stuffing.add(&account, ts, src, raw());
        if n >= t.threshold {
            let who = format!("account:{account}");
            let summary = format!(
                "{who} failed to sign in from {n} sources in {} s",
                t.window_secs
            );
            let (values, evidence) = shown(&self.stuffing, &account, max, |a| a.to_string());
            found.push(Found {
                rule: "stuffing",
                confidence: Confidence::Medium,
                entity: who,
                summary,
                counted: "sources",
                threshold: t.threshold,
                window_secs: t.window_secs,
                observed: n,
                values,
                evidence,
            });
        }
        true
    }

    // ---- 3: fast reconnaissance ----

    fn is_connection(&self, e: &Event) -> bool {
        e.flow.is_some()
            && match e.source {
                Source::Flowlanes => true,
                Source::Zeek => e.kind == "conn",
                Source::Suricata => e.kind == "flow",
                _ => false,
            }
    }

    fn recon(&mut self, e: &Event, ts: i64, found: &mut Vec<Found>) -> Result<(), &'static str> {
        let Some(f) = e.flow else {
            return Err("not_relevant");
        };
        let (src, dst) = (folded(f.src_ip), folded(f.dst_ip));
        let inside = |a: &IpAddr| self.cfg.internal.iter().any(|n| n.contains(a));
        if !inside(&src) {
            return Err("source_not_internal");
        }
        let group = match dst {
            IpAddr::V4(a) => a.is_multicast() || a.is_broadcast() || a.octets()[3] == 255,
            IpAddr::V6(a) => a.is_multicast(),
        };
        if group {
            return Err("multicast_or_broadcast");
        }
        if is_reply(e, &f) {
            return Err("reply");
        }
        let max = self.cfg.evidence_max;
        // Browsing reaches many outside hosts; only inside hosts are counted
        // unless the configuration says otherwise.
        if self.cfg.host_sweep_external || inside(&dst) {
            let t = self.cfg.host_sweep;
            let n = self.hosts.add(&src, ts, dst, e.raw.clone());
            if n >= t.threshold {
                let who = EntityId::address(src).to_string();
                let summary = format!("{who} reached {n} hosts in {} s", t.window_secs);
                let (values, evidence) = shown(&self.hosts, &src, max, |a| a.to_string());
                found.push(Found {
                    rule: "host_sweep",
                    confidence: Confidence::Medium,
                    entity: who,
                    summary,
                    counted: "hosts",
                    threshold: t.threshold,
                    window_secs: t.window_secs,
                    observed: n,
                    values,
                    evidence,
                });
            }
        }
        if let Some(port) = f.dst_port {
            let t = self.cfg.port_sweep;
            let key = (src, dst);
            let n = self.ports.add(&key, ts, (f.proto, port), e.raw.clone());
            if n >= t.threshold {
                let who = EntityId::address(src).to_string();
                let summary = format!("{who} tried {n} ports of {dst} in {} s", t.window_secs);
                let (values, evidence) = shown(&self.ports, &key, max, |(p, n)| format!("{p}/{n}"));
                found.push(Found {
                    rule: "port_sweep",
                    confidence: Confidence::Medium,
                    entity: who,
                    summary,
                    counted: "ports",
                    threshold: t.threshold,
                    window_secs: t.window_secs,
                    observed: n,
                    values,
                    evidence,
                });
            }
        }
        Ok(())
    }
}

fn shown<K, V>(
    w: &Window<K, V>,
    k: &K,
    max: usize,
    f: impl Fn(&V) -> String,
) -> (Vec<String>, Vec<Value>)
where
    K: Clone + Eq + std::hash::Hash + Ord,
    V: Clone + Eq + std::hash::Hash + Ord,
{
    w.values(k)
        .into_iter()
        .take(max)
        .map(|(v, _, e)| (f(v), e.clone()))
        .unzip()
}
