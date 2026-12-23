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
//! | `table_full` | more sources, accounts or targets at once than a window can follow, so that another finding may have been missed | medium |
//!
//! Time is the events' own, so the same input gives the same detections. An
//! event from the future is the exception; see [`Rules::see`].
//!
//! Memory is bounded, so a flood that is large enough can always push out
//! what the rules know of somebody else. It cannot do so unseen: that is what
//! `table_full` is for.

#![forbid(unsafe_code)]

mod config;

pub use config::Config;

use serde::Serialize;
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap};
use std::hash::{DefaultHasher, Hash, Hasher};
use std::net::IpAddr;
use std::sync::Arc;
use tw_event::{Event, Flow, Source, proto};
use tw_key::EntityId;
use tw_window::{Distinct, Limits, Lost};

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
    /// Original events, one per value, as many as were kept. Of a very large
    /// one only the start.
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
    /// Events dated further ahead of the clock than allowed.
    pub clock_ahead: u64,
    /// What the windows could not count or keep, by reason. `entities` grows
    /// when somebody floods the rules with sources or targets.
    pub window_losses: BTreeMap<&'static str, u64>,
}

/// An event as text: far smaller than as a parsed value.
type Raw = Arc<str>;
type Window<K, V> = Distinct<K, V, Raw>;

pub struct Rules {
    cfg: Config,
    spraying: Window<IpAddr, String>,
    stuffing: Window<String, IpAddr>,
    hosts: Window<IpAddr, IpAddr>,
    ports: Window<(IpAddr, IpAddr), (u8, u16)>,
    /// When each finding was last reported, and how large it was.
    reported: HashMap<(&'static str, String), (i64, usize)>,
    /// The latest believable time of an event, and this machine's time when
    /// it was seen.
    clock: Option<(i64, i64)>,
    /// Entities each window had lost when that was last looked at.
    lost: [u64; 4],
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
        let max = |threshold: usize| Limits {
            keys: l.max_entities,
            close: threshold.div_ceil(2).max(2),
            values: l.max_values,
            total: l.max_total_values,
            evidence: cfg.evidence_max,
            bytes: l.max_evidence_bytes,
        };
        Rules {
            spraying: Distinct::new(
                cfg.spraying.window_secs * SECOND,
                max(cfg.spraying.threshold),
            ),
            stuffing: Distinct::new(
                cfg.stuffing.window_secs * SECOND,
                max(cfg.stuffing.threshold),
            ),
            hosts: Distinct::new(
                cfg.host_sweep.window_secs * SECOND,
                max(cfg.host_sweep.threshold),
            ),
            ports: Distinct::new(
                cfg.port_sweep.window_secs * SECOND,
                max(cfg.port_sweep.threshold),
            ),
            reported: HashMap::new(),
            clock: None,
            lost: [0; 4],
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
            let Lost {
                late,
                values,
                keys,
                evidence,
            } = l;
            for (k, n) in [
                ("late", late),
                ("values", values),
                ("entities", keys),
                ("evidence", evidence),
            ] {
                if n > 0 {
                    *s.window_losses.entry(k).or_default() += n;
                }
            }
        }
        s
    }

    /// The time to use for an event dated `ts`, if there is one.
    ///
    /// Taken at its word, one event from the future would make all later ones
    /// of the same source look too old to count, and the rules would see
    /// nothing more of it. Dropping it would hide whatever has a wrong clock.
    /// So it is counted, and taken to have happened now. "Now" is not this
    /// machine's time when old files are being read, but the latest believable
    /// time of an event, moved on by what has gone by since.
    fn believable(&mut self, ts: i64, now: i64) -> Option<i64> {
        let ahead = self.cfg.max_ahead_secs * SECOND;
        if ts > now.saturating_add(ahead) {
            self.stats.clock_ahead += 1;
            let (at, seen) = self.clock?;
            let gone = now.saturating_sub(seen).max(0);
            return Some(at.saturating_add(gone).min(now));
        }
        let ts = ts.min(now);
        if self.clock.is_none_or(|(at, _)| ts >= at) {
            self.clock = Some((ts, now));
        }
        Some(ts)
    }

    /// Looks at one event. `now` is the time by this machine's clock, in
    /// microseconds since 1970; it only matters for events dated after it.
    pub fn see(&mut self, e: &Event, now: i64) -> Vec<Detection> {
        self.stats.events += 1;
        let Some(ts) = e.ts_micros else {
            return self.skip("no_time");
        };
        let believed = self.believable(ts, now);
        if let Some(a) = source_of(e)
            && self.cfg.ignore_sources.iter().any(|n| n.contains(&a))
        {
            return self.skip("ignored_source");
        }
        let mut found: Vec<Found> = Vec::new();
        let canary = self.canary(e);
        // Nothing has told the time yet: only a rule without a window can
        // look at it. The next event that can be believed changes that.
        let ts = match (believed, &canary) {
            (Some(t), _) => t,
            (None, Some(_)) => now,
            (None, None) => return self.skip("no_believable_time"),
        };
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
        self.table_full(&mut found);
        found
            .into_iter()
            .filter_map(|f| self.report(f, ts))
            .collect()
    }

    /// The event as kept for evidence.
    fn raw(&self, e: &Event) -> Raw {
        let text = e.raw.to_string();
        let max = self.cfg.limits.max_event_bytes;
        // What reads it later has limits on depth of its own.
        if text.len() <= max && !deeper(&e.raw, MAX_DEPTH) {
            return text.into();
        }
        // Escaping can double it.
        let start = start_of(&text, max / 3);
        json!({"cut": true, "bytes": text.len(), "start": start})
            .to_string()
            .into()
    }

    fn skip(&mut self, why: &'static str) -> Vec<Detection> {
        *self.stats.not_used.entry(why).or_default() += 1;
        vec![]
    }

    /// Reports a finding once per quiet time, or again when it has doubled.
    fn report(&mut self, f: Found, ts: i64) -> Option<Detection> {
        let key = (f.rule, f.entity.clone());
        let quiet = (self.cfg.quiet_secs * SECOND).unsigned_abs();
        if let Some((at, n)) = self.reported.get(&key)
            && ts.abs_diff(*at) < quiet
            && f.observed < n * 2
        {
            *self.stats.repeats.entry(f.rule).or_default() += 1;
            return None;
        }
        if self.reported.len() >= self.cfg.limits.max_entities {
            self.reported.retain(|_, (at, _)| ts.abs_diff(*at) < quiet);
        }
        if self.reported.len() >= self.cfg.limits.max_entities {
            // The oldest may be reported once more. Nothing is missed.
            let old = self.reported.iter().min_by_key(|x| x.1.0);
            if let Some(k) = old.map(|x| x.0.clone()) {
                self.reported.remove(&k);
            }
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

    /// Says so when a window has had to forget an entity it was following.
    fn table_full(&mut self, found: &mut Vec<Found>) {
        let now = [
            ("spraying", self.spraying.lost.keys, self.spraying.keys()),
            ("stuffing", self.stuffing.lost.keys, self.stuffing.keys()),
            ("host_sweep", self.hosts.lost.keys, self.hosts.keys()),
            ("port_sweep", self.ports.lost.keys, self.ports.keys()),
        ];
        for ((rule, lost, keys), before) in now.into_iter().zip(&mut self.lost) {
            if std::mem::replace(before, lost) == lost {
                continue;
            }
            found.push(Found {
                rule: "table_full",
                confidence: Confidence::Medium,
                entity: format!("rule:{rule}"),
                summary: format!(
                    "{rule} follows {keys} entities and had to forget one that was active: a flood may be hiding something"
                ),
                counted: "entities",
                threshold: self.cfg.limits.max_entities,
                window_secs: 0,
                observed: keys,
                values: vec![],
                evidence: vec![],
            });
        }
    }

    // ---- 1: canary ----

    fn canary(&self, e: &Event) -> Option<Found> {
        let c = &self.cfg.canary;
        let what = if e.source == Source::Opencanary {
            // Types below 2000 are the program's own messages.
            let kind: i64 = e.kind.rsplit('.').next()?.parse().ok()?;
            (kind >= 2000).then(|| {
                let port = e.raw["dst_port"].as_i64().unwrap_or(-1);
                format!(
                    "canary {} on port {port}",
                    short(e.host.as_deref().unwrap_or("?"))
                )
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
            None => EntityId::host(&short(e.host.as_deref().unwrap_or("unknown")))?.to_string(),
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
            evidence: vec![parsed(&self.raw(e))],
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
        let account = short(&account);
        let max = self.cfg.evidence_max;
        let raw = self.raw(e);
        let t = self.cfg.spraying;
        let n = self.spraying.add(&src, ts, account.clone(), raw.clone());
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
        let n = self.stuffing.add(&account, ts, src, raw);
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
        let raw = self.raw(e);
        // Browsing reaches many outside hosts; only inside hosts are counted
        // unless the configuration says otherwise.
        if self.cfg.host_sweep_external || inside(&dst) {
            let t = self.cfg.host_sweep;
            let n = self.hosts.add(&src, ts, dst, raw.clone());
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
            let n = self.ports.add(&key, ts, (f.proto, port), raw);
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

/// Bytes of evidence in one detection.
const MAX_SHOWN: usize = 64 << 10;

/// Levels of nesting kept in evidence. Events of the sources have about six.
const MAX_DEPTH: usize = 16;

fn deeper(v: &Value, than: usize) -> bool {
    match v {
        Value::Array(a) => than == 0 || a.iter().any(|v| deeper(v, than - 1)),
        Value::Object(o) => than == 0 || o.values().any(|v| deeper(v, than - 1)),
        _ => false,
    }
}

fn parsed(raw: &Raw) -> Value {
    serde_json::from_str(raw).unwrap_or_else(|_| raw.to_string().into())
}

/// The first `max` bytes, or a little less to end with a whole character.
fn start_of(s: &str, max: usize) -> &str {
    let end = (0..=max.min(s.len()))
        .rev()
        .find(|i| s.is_char_boundary(*i));
    &s[..end.unwrap_or(0)]
}

/// Names come from whoever tries to sign in. A very long one is kept as its
/// start and a hash of the whole.
fn short(name: &str) -> String {
    if name.len() <= 200 {
        return name.into();
    }
    let mut h = DefaultHasher::new();
    name.hash(&mut h);
    let start = start_of(name, 100);
    format!("{start}...{:016x}", h.finish())
}

fn shown<K, V>(
    w: &Window<K, V>,
    k: &K,
    max: usize,
    f: impl Fn(&V) -> String,
) -> (Vec<String>, Vec<Value>)
where
    K: Clone + Eq + Hash + Ord,
    V: Clone + Eq + Hash + Ord,
{
    let all = w.values(k);
    let values = all.iter().take(max).map(|v| f(v.0)).collect();
    let mut bytes = 0;
    let evidence = all
        .iter()
        .filter_map(|v| v.2)
        .take(max)
        .take_while(|e| {
            bytes += e.len();
            bytes <= MAX_SHOWN
        })
        .map(parsed);
    (values, evidence.collect())
}
