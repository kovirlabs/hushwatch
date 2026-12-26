//! Signature hits (Suricata's alerts, and rules of Wazuh that stand for one) as
//! evidence about the hosts at both ends.
//!
//! Most hits mean nothing by themselves, so they are kept and counted, and
//! reported when another rule finds something about the same host within the
//! window, before or after. Only a few kinds are reported by themselves
//! ([`Settings::alone_categories`]).
//!
//! **Once.** Another rule's finding opens an *episode* of its entity, which
//! lasts for one window. The first hit that fits makes a detection, dated like
//! the finding and not like the hit, so the order in which they come does not
//! matter. What fits later changes that detection, under the same id: when the
//! signatures have doubled, when a worse one comes, and once at the end. It
//! only gets stronger: what it has said once stays, also when the hits behind
//! it have been forgotten since. After a restart that is up to whoever stores
//! it, with the help of [`Detection::weight`].
//!
//! **Forged senders.** A single packet can carry any sender. Only a TCP
//! connection whose content Suricata followed shows that both ends are who they
//! say; everything else is evidence too, and marked as weaker.
//!
//! **Room.** Hits are kept for as long as there is room, not only for a window,
//! because other findings can come hours late. Followed connections and single
//! packets, and inside and outside hosts, have room of their own each, so forged
//! packets push out nothing but their like. A host has a fixed number of places;
//! mild hits make way before severe ones, and of equal ones neither the first
//! nor the latest.
//!
//! Names of signatures come from a rule file and may hold text of strangers.
//! They are cleaned and shortened, and only ever shown.

use crate::{Confidence, Detection, Found, MAX_SHOWN, Raw, SECOND, keep, parsed, text};
use serde::{Deserialize, Serialize};
use std::cell::LazyCell;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::hash::{DefaultHasher, Hash, Hasher};
use std::net::IpAddr;
use std::sync::Arc;
use tw_event::{Event, Mac, Source, came_from, clean, proto};
use tw_key::{EntityId, community_id};

/// The rule for a signature that is reported by itself.
const ALONE: &str = "signature";

/// Longest name of a signature, in bytes.
const NAME: usize = 120;
/// Largest original event kept, in bytes.
const EVENT: usize = 4 << 10;
/// Original events of the other finding in a detection.
const OTHER_EVENTS: usize = 3;
/// Connections remembered of one hit or finding.
const CONNECTIONS: usize = 8;
/// Findings of one rule that a host is tied to at once. Beyond it the oldest
/// is let go and counted; those of another rule are never touched.
const TIES: usize = 16;
/// Signatures counted by name, and how many of them the status shows.
const OFTEN: usize = 200;
const OFTEN_SHOWN: usize = 20;
/// A detection that has grown after its episode is stored no sooner than this.
const LATER: i64 = 60 * SECOND;

/// The settings, `[signatures]` below `[rules]`.
#[derive(Clone, Debug, PartialEq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Settings {
    /// Wazuh rules that stand for a signature of another sensor, by id.
    pub wazuh_rules: Vec<String>,
    /// A hit and another finding belong together if no more than this lies
    /// between them. After a restart the engine only knows what it reads again,
    /// so keep it well below the engine's `replay_secs`.
    pub window_secs: i64,
    /// A hit is reported by itself if its severity is this or worse (1 is the
    /// worst, 0 is never) and its category is one of `alone_categories`.
    pub alone_severity: u8,
    /// By default those that say that something has succeeded or that malware
    /// is talking. Attempts are not among them: anyone can send one.
    pub alone_categories: Vec<String>,
    /// Hosts reported like that in one window; twice, for followed connections
    /// and for the rest. Beyond it hits are still evidence.
    pub max_alone: usize,
    /// Signatures that are no evidence, by number. They are counted.
    pub ignore: Vec<u64>,
    /// The same by category. By default what Suricata says about packets it
    /// finds odd, which a mirror port that loses some makes all the time.
    pub ignore_categories: Vec<String>,
    /// Hosts with hits that are kept, in four equal parts; also the findings
    /// kept, a quarter of it for each rule.
    pub max_entities: usize,
    /// Different hits kept of one host.
    pub per_entity: usize,
    /// Different hits kept of all hosts together.
    pub max_total: usize,
    pub max_evidence_bytes: usize,
}

impl Default for Settings {
    fn default() -> Self {
        let words = |w: &[&str]| w.iter().map(|s| s.to_string()).collect();
        Settings {
            wazuh_rules: vec![],
            window_secs: 600,
            alone_severity: 1,
            alone_categories: words(&[
                "A Network Trojan was detected",
                "Malware Command and Control Activity Detected",
                "Domain Observed Used for C2 Detected",
                "Targeted Malicious Activity was Detected",
                "Successful Administrator Privilege Gain",
                "Successful User Privilege Gain",
                "Successful Credential Theft Detected",
            ]),
            max_alone: 100,
            ignore: vec![],
            ignore_categories: words(&[
                "Generic Protocol Command Decode",
                "Not Suspicious Traffic",
            ]),
            max_entities: 4_000,
            per_entity: 64,
            max_total: 32_000,
            max_evidence_bytes: 8 << 20,
        }
    }
}

impl Settings {
    pub fn check(&self) -> Result<(), String> {
        if !(1..=366 * 86_400).contains(&self.window_secs) {
            return Err("[signatures] window_secs must be 1 to a year".into());
        }
        if self.max_entities < 8 || self.per_entity < 4 || self.max_total < 4 * self.per_entity {
            return Err("[signatures] needs max_entities of 8 or more, per_entity of 4 or more, and max_total of 4 times that".into());
        }
        Ok(())
    }
}

/// What became of the hits.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Stats {
    pub events: u64,
    /// `1` is the worst.
    pub by_severity: BTreeMap<&'static str, u64>,
    /// Of `events`, the ones in a connection that was followed.
    pub followed: u64,
    /// Only counted, by reason.
    pub not_evidence: BTreeMap<&'static str, u64>,
    /// Hosts with hits, and different hits, that are kept now. A hit counts
    /// for both of its ends.
    pub hosts: usize,
    pub kept: usize,
    /// What the limits have cost, by reason.
    pub lost: BTreeMap<&'static str, u64>,
    /// Detections stored again because they had grown.
    pub updates: u64,
    /// The most frequent. Numbers can be too high when there are very many.
    pub most: Vec<Often>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Often {
    pub signature: String,
    pub events: u64,
}

/// Something to find a host by.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Subject {
    Address(IpAddr),
    Mac(Mac),
}

impl Subject {
    /// `None` for what is not one host.
    pub fn address(a: IpAddr) -> Option<Subject> {
        let EntityId::Address(a) = EntityId::address(a) else {
            return None;
        };
        let nobody = match a {
            IpAddr::V4(v) => v.is_broadcast(),
            IpAddr::V6(_) => false,
        };
        let one = !(nobody || a.is_multicast() || a.is_unspecified() || a.is_loopback());
        one.then_some(Subject::Address(a))
    }

    pub fn mac(m: Mac) -> Option<Subject> {
        (!m.is_group() && m.0 != [0; 6]).then_some(Subject::Mac(m))
    }
}

impl std::fmt::Display for Subject {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Subject::Address(a) => EntityId::address(*a).fmt(f),
            Subject::Mac(m) => EntityId::Mac(*m).fmt(f),
        }
    }
}

/// One end of the traffic: its address, else its hardware address.
type End = Option<Subject>;

/// Which signature. Never by its name alone.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Id {
    /// Group and number.
    Suricata(u64, u64),
    /// Rule, and what it names, as a hash.
    Wazuh(u64),
}

/// A hit as read from an event.
pub struct Alert {
    id: Id,
    /// Number and name, safe to show.
    label: String,
    category: String,
    severity: u8,
    from: End,
    to: End,
    /// Hardware addresses of the two.
    macs: [End; 2],
    connection: Option<u64>,
    followed: bool,
    /// Who began the connection, or else sent the packet.
    pub began: Option<IpAddr>,
}

/// A hit, for others than the rules.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignatureHit {
    /// Number and name, safe to show.
    pub label: String,
    pub category: String,
    /// 1 is the worst.
    pub severity: u8,
    /// Suricata followed a TCP connection and knew what was spoken in it. So both
    /// ends took part, unless somebody has forged both sides.
    pub completed: bool,
    /// The ends that are inside, and if none is, who began it.
    pub about: Vec<IpAddr>,
}

impl Alert {
    pub fn hit(self, inside: impl Fn(IpAddr) -> bool) -> SignatureHit {
        let address = |s: End| match s {
            Some(Subject::Address(a)) => Some(a),
            _ => None,
        };
        let ends = [address(self.from), address(self.to)];
        let mut about: Vec<IpAddr> = ends.into_iter().flatten().filter(|a| inside(*a)).collect();
        about.dedup();
        if about.is_empty() {
            let began = self.began.and_then(Subject::address);
            about.extend(address(began));
        }
        SignatureHit {
            label: self.label,
            category: self.category,
            severity: self.severity,
            completed: self.followed,
            about,
        }
    }
}

fn hash(x: impl Hash) -> u64 {
    let mut h = DefaultHasher::new();
    x.hash(&mut h);
    h.finish()
}

/// The connection of an event, to tell whether two are about the same one.
pub fn connection(e: &Event) -> Option<u64> {
    let own = || community_id(e.flow.as_ref()?).ok();
    e.reported_community_id.clone().or_else(own).map(hash)
}

impl Alert {
    /// `None` if the event is no signature hit.
    pub fn read(e: &Event, set: &Settings) -> Option<Alert> {
        match e.source {
            Source::Suricata if e.kind == "alert" => Some(Self::suricata(e)),
            Source::Wazuh => {
                let rule = text(&e.raw, "rule.id")?;
                (set.wazuh_rules.iter().any(|r| r == rule)).then(|| Self::wazuh(e, rule))
            }
            _ => None,
        }
    }

    fn suricata(e: &Event) -> Alert {
        let (a, flow) = (&e.raw["alert"], &e.raw["flow"]);
        let n = |k: &str, other| a[k].as_u64().unwrap_or(other);
        let (gid, sid) = (n("gid", 1), n("signature_id", 0));
        let name = clean(a["signature"].as_str().unwrap_or("no name"), NAME);
        let both = ["pkts_toserver", "pkts_toclient"]
            .iter()
            .all(|k| flow[*k].as_u64().is_some_and(|n| n > 0));
        // Suricata only looks for a protocol in what it has put together of a
        // connection, and for that it has to see the whole handshake. Who
        // forges a sender does not get the answer, and cannot complete one.
        let known = text(&e.raw, "app_proto").is_some_and(|p| p != "failed");
        let tcp = e.flow.is_some_and(|f| f.proto == proto::TCP);
        let ends = e.flow.map(|f| (f.src_ip, f.dst_ip));
        let began = text(flow, "src_ip").and_then(|a| a.parse().ok());
        let began = began.or(match text(&e.raw, "direction") {
            Some("to_client") => ends.map(|e| e.1),
            _ => ends.map(|e| e.0),
        });
        let link = e.link.unwrap_or_default();
        Alert {
            id: Id::Suricata(gid, sid),
            label: format!("{gid}:{sid} {name}"),
            category: clean(a["category"].as_str().unwrap_or(""), NAME),
            severity: u8::try_from(n("severity", 3)).unwrap_or(u8::MAX).max(1),
            from: ends.and_then(|e| Subject::address(e.0)),
            to: ends.and_then(|e| Subject::address(e.1)),
            macs: [link.src_mac, link.dst_mac].map(|m| m.and_then(Subject::mac)),
            connection: connection(e),
            followed: tcp && both && known,
            began,
        }
    }

    /// The gateway's own detections, in the words of the UniFi decoder. It names
    /// the two ends in different ways, and often only one by its address.
    fn wazuh(e: &Event, rule: &str) -> Alert {
        let get = |names: &[&str]| names.iter().find_map(|n| text(&e.raw["data"], n));
        let address = |names: &[&str]| get(names)?.trim().parse::<IpAddr>().ok();
        let mac = |name: &str| Subject::mac(get(&[name])?.trim().parse().ok()?);
        let src = (e.flow.map(|f| f.src_ip)).or_else(|| address(&came_from::CONNECTION));
        let dst = (e.flow.map(|f| f.dst_ip))
            .or_else(|| address(&["dstip", "dst", "unifi_dst_client_ip"]));
        let macs = [mac("unifi_src_client_mac"), mac("unifi_dst_client_mac")];
        let name = get(&["unifi_ips_signature"])
            .or_else(|| text(&e.raw, "rule.description"))
            .unwrap_or("no name");
        let name = clean(name, NAME);
        Alert {
            id: Id::Wazuh(hash((rule, &name))),
            label: format!("wazuh:{} {name}", clean(rule, 20)),
            category: String::new(),
            severity: match get(&["unifi_risk"]) {
                Some("high") => 1,
                Some("low") => 3,
                _ => 2,
            },
            from: src.and_then(Subject::address).or(macs[0]),
            to: dst.and_then(Subject::address).or(macs[1]),
            macs,
            connection: connection(e),
            followed: false,
            began: src,
        }
    }
}

/// Which hit of a host. The time is cut into windows, so that one says when it
/// was seen to within a window, however long it goes on.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct Key {
    id: Id,
    from: End,
    to: End,
    slice: i64,
}

#[derive(Clone)]
struct Hit {
    first: i64,
    last: i64,
    events: u64,
    severity: u8,
    followed: bool,
    alone: bool,
    label: Arc<str>,
    category: Arc<str>,
    connections: Vec<u64>,
    raw: Option<Raw>,
    order: u64,
}

impl Hit {
    fn bytes(&self) -> usize {
        self.raw.as_ref().map_or(0, |r| r.len())
    }
}

#[derive(Default)]
struct Held {
    hits: HashMap<Key, Hit>,
    order: u64,
    touched: i64,
    newest: i64,
    /// Events that found no room, by slice.
    dropped: BTreeMap<i64, u64>,
}

impl Held {
    /// The hit that is missed least: one from long ago, else a mild one, and
    /// among those neither the first nor the latest, because an attacker may
    /// make noise before or after what matters.
    fn least(&self, window: i64) -> Option<Key> {
        let old = self.newest.saturating_sub(window.saturating_mul(2));
        let worth = |h: &Hit| (h.last > old, h.alone, std::cmp::Reverse(h.severity));
        let least = self.hits.values().map(worth).min()?;
        let mut same: Vec<(u64, &Key)> = (self.hits.iter())
            .filter(|(_, h)| worth(h) == least)
            .map(|(k, h)| (h.order, k))
            .collect();
        let middle = if least.0 { same.len() / 2 } else { 0 };
        Some(*same.select_nth_unstable_by_key(middle, |x| x.0).1.1)
    }
}

#[derive(Clone, Copy, Default)]
struct Lost {
    hosts: u64,
    events: u64,
    evidence: u64,
}

/// Hits by host, with a limit of its own.
struct Pool {
    held: HashMap<Subject, Held>,
    /// Hosts by the arrival of their last hit.
    order: BTreeMap<u64, Subject>,
    arrivals: u64,
    total: usize,
    bytes: usize,
    lost: Lost,
}

impl Pool {
    fn new() -> Pool {
        Pool {
            held: HashMap::new(),
            order: BTreeMap::new(),
            arrivals: 0,
            total: 0,
            bytes: 0,
            lost: Lost::default(),
        }
    }

    /// Lets go of the host without a hit for the longest.
    fn drop_oldest(&mut self, long_ago: i64) {
        let Some((_, s)) = self.order.pop_first() else {
            return;
        };
        if let Some(h) = self.held.remove(&s) {
            self.total -= h.hits.len();
            self.bytes -= h.hits.values().map(Hit::bytes).sum::<usize>();
            self.lost.hosts += u64::from(h.touched > long_ago);
        }
    }

    /// Returns whether the hit is a new one.
    fn add(
        &mut self,
        s: Subject,
        key: Key,
        ts: i64,
        latest: i64,
        set: &Settings,
        hit: impl FnOnce() -> Hit,
    ) -> bool {
        let window = set.window_secs * SECOND;
        let long_ago = latest.saturating_sub(window.saturating_mul(2));
        let mut h = self.held.remove(&s).unwrap_or_else(|| Held {
            newest: ts,
            ..Held::default()
        });
        self.order.remove(&h.order);
        self.arrivals += 1;
        h.order = self.arrivals;
        h.touched = latest;
        h.newest = h.newest.max(ts);
        let new = match h.hits.get_mut(&key) {
            Some(old) => {
                (old.first, old.last) = (old.first.min(ts), old.last.max(ts));
                old.events += 1;
                // The same signature can be rated otherwise by now.
                let hit = hit();
                if hit.severity < old.severity {
                    (old.severity, old.category) = (hit.severity, hit.category);
                }
                old.alone |= hit.alone;
                false
            }
            None => {
                let mut hit = hit();
                hit.order = self.arrivals;
                let most = set.max_evidence_bytes / 4;
                while self.bytes + hit.bytes() > most
                    && (self.order.first_key_value())
                        .is_some_and(|(_, s)| self.held[s].touched <= long_ago)
                {
                    self.drop_oldest(long_ago);
                }
                if self.bytes + hit.bytes() > most {
                    hit.raw = None;
                    self.lost.evidence += 1;
                }
                self.bytes += hit.bytes();
                self.total += 1;
                h.hits.insert(key, hit);
                true
            }
        };
        if h.hits.len() > set.per_entity
            && let Some(k) = h.least(window)
            && let Some(gone) = h.hits.remove(&k)
        {
            self.total -= 1;
            self.bytes -= gone.bytes();
            if gone.last > long_ago {
                self.lost.events += gone.events;
            }
            *h.dropped.entry(k.slice).or_default() += gone.events;
            while h.dropped.len() > 16 {
                h.dropped.pop_first();
            }
        }
        while self.held.len() >= (set.max_entities / 4).max(1)
            || (self.total > set.max_total / 4 && !self.held.is_empty())
        {
            self.drop_oldest(long_ago);
        }
        self.order.insert(h.order, s);
        self.held.insert(s, h);
        new
    }
}

/// What another rule has found, or that a hit is to be reported by itself.
struct Episode {
    rule: &'static str,
    confidence: Confidence,
    entity: String,
    summary: String,
    /// The time of the detection.
    anchor: i64,
    from: i64,
    to: i64,
    about: BTreeSet<Subject>,
    connections: Vec<u64>,
    evidence: Vec<Raw>,
    /// The worst hit that belongs to it, whatever becomes of the others.
    worst: Option<Match>,
    told: Option<Told>,
    /// When it is stored again, if it has grown.
    due: Option<i64>,
}

/// What the stored detection says. A later one says no less.
struct Told {
    /// Of one signature between two hosts each.
    signatures: usize,
    kinds: usize,
    events: u64,
    dropped: u64,
    worst: u8,
    confidence: Confidence,
    followed: bool,
    same: bool,
    names: Vec<Arc<str>>,
    /// Signatures since then.
    more: usize,
}

impl Episode {
    /// How far a hit may lie from it.
    fn reach(&self, window: i64) -> (i64, i64) {
        let w = if self.rule == ALONE { 0 } else { window };
        (self.from.saturating_sub(w), self.to.saturating_add(w))
    }

    fn bytes(&self) -> usize {
        let worst = self.worst.as_ref().map_or(0, |m| m.hit.bytes());
        self.evidence.iter().map(|r| r.len()).sum::<usize>() + worst
    }
}

#[derive(Default)]
struct Episodes {
    /// By number, in the order they were opened.
    all: BTreeMap<u64, Episode>,
    by_entity: HashMap<(&'static str, String), Vec<u64>>,
    by_subject: HashMap<Subject, Vec<u64>>,
    by_rule: BTreeMap<&'static str, BTreeSet<u64>>,
    due: BTreeSet<(i64, u64)>,
    next: u64,
    bytes: usize,
    lost: u64,
    /// Hosts that a finding is no longer, or never was, tied to.
    untied: u64,
}

fn unlink<K: Eq + Hash>(map: &mut HashMap<K, Vec<u64>>, key: &K, id: u64) {
    if let Some(ids) = map.get_mut(key) {
        ids.retain(|i| *i != id);
        if ids.is_empty() {
            map.remove(key);
        }
    }
}

impl Episodes {
    fn close(&mut self, id: u64, long_ago: i64) {
        let Some(e) = self.all.remove(&id) else {
            return;
        };
        self.bytes -= e.bytes();
        self.lost += u64::from(e.to > long_ago);
        if let Some(due) = e.due {
            self.due.remove(&(due, id));
        }
        for s in &e.about {
            unlink(&mut self.by_subject, s, id);
        }
        unlink(&mut self.by_entity, &(e.rule, e.entity), id);
        if let Some(ids) = self.by_rule.get_mut(e.rule) {
            ids.remove(&id);
        }
    }

    /// Ties the episode to a host.
    fn tie(&mut self, id: u64, s: Subject, most: usize, long_ago: i64) {
        let Some(e) = self.all.get_mut(&id) else {
            return;
        };
        if e.about.contains(&s) {
            return;
        }
        if e.about.len() >= most {
            self.untied += 1;
            return;
        }
        let rule = e.rule;
        e.about.insert(s);
        let ids = self.by_subject.entry(s).or_default();
        let like = |i: &u64| self.all.get(i).filter(|e| e.rule == rule);
        if ids.iter().filter(|i| like(i).is_some()).count() >= TIES
            && let Some((to, old)) = ids.iter().filter_map(|i| Some((like(i)?.to, *i))).min()
        {
            ids.retain(|i| *i != old);
            self.untied += u64::from(to > long_ago);
            if let Some(e) = self.all.get_mut(&old) {
                e.about.remove(&s);
            }
        }
        self.by_subject.entry(s).or_default().push(id);
    }

    /// Keeps the hit in the episode if it is the worst so far.
    fn keep_worst(&mut self, id: u64, m: &Match, most: usize) {
        let Some(e) = self.all.get_mut(&id) else {
            return;
        };
        let rank = |m: &Match| (m.hit.severity, !m.hit.followed);
        if e.worst.as_ref().is_some_and(|w| rank(w) <= rank(m)) {
            return;
        }
        let mut m = m.clone();
        self.bytes -= e.bytes();
        e.worst = None;
        if self.bytes + e.bytes() + m.hit.bytes() > most {
            m.hit.raw = None;
        }
        e.worst = Some(m);
        self.bytes += e.bytes();
    }

    fn schedule(&mut self, id: u64, latest: i64, window: i64) {
        if let Some(e) = self.all.get_mut(&id)
            && e.due.is_none()
        {
            let end = e.anchor.saturating_add(window.saturating_mul(2));
            let due = end.max(latest.saturating_add(LATER));
            e.due = Some(due);
            self.due.insert((due, id));
        }
    }
}

/// Hits of one signature between two hosts, over all that is kept.
#[derive(Clone)]
struct Match {
    id: Id,
    from: End,
    to: End,
    hit: Hit,
}

pub struct Signatures {
    set: Settings,
    /// Different values and original events shown in a detection.
    shown: usize,
    /// Hosts tied to one episode.
    most_about: usize,
    /// By whether the connection was followed, and whether the host is inside.
    pools: [Pool; 4],
    episodes: Episodes,
    /// Of `alone`: when this window began, and hosts reported in it.
    alone: [(i64, usize); 2],
    alone_full: u64,
    often: HashMap<Id, (Arc<str>, u64)>,
    stats: Stats,
    /// What was lost when [`Signatures::full`] was last asked.
    before: u64,
}

fn rank(c: Confidence) -> u8 {
    match c {
        Confidence::Low => 0,
        Confidence::Medium => 1,
        Confidence::High => 2,
    }
}

fn end(e: End) -> String {
    e.map_or("an unknown host".into(), |s| s.to_string())
}

/// The rule for a hit that coincides with another rule's finding.
fn together(rule: &str) -> Option<&'static str> {
    Some(match rule {
        "canary" => "signature_and_canary",
        "spraying" => "signature_and_spraying",
        "stuffing" => "signature_and_stuffing",
        "host_sweep" => "signature_and_host_sweep",
        "port_sweep" => "signature_and_port_sweep",
        "late_events" => "signature_and_late_events",
        "new_message" => "signature_and_new_message",
        "rare_message" => "signature_and_rare_message",
        _ => return None,
    })
}

impl Signatures {
    pub fn new(set: Settings, shown: usize, most_about: usize) -> Signatures {
        Signatures {
            set,
            shown,
            most_about,
            pools: std::array::from_fn(|_| Pool::new()),
            episodes: Episodes::default(),
            alone: [(i64::MIN, 0); 2],
            alone_full: 0,
            often: HashMap::new(),
            stats: Stats::default(),
            before: 0,
        }
    }

    pub fn settings(&self) -> &Settings {
        &self.set
    }

    fn window(&self) -> i64 {
        self.set.window_secs * SECOND
    }

    fn long_ago(&self, latest: i64) -> i64 {
        latest.saturating_sub(self.window().saturating_mul(2))
    }

    pub fn stats(&self) -> Stats {
        let mut s = self.stats.clone();
        s.hosts = self.pools.iter().map(|p| p.held.len()).sum();
        s.kept = self.pools.iter().map(|p| p.total).sum();
        let sum = |of: fn(&Lost) -> u64| self.pools.iter().map(|p| of(&p.lost)).sum();
        for (why, n) in [
            ("hosts", sum(|l| l.hosts)),
            ("events", sum(|l| l.events)),
            ("evidence", sum(|l| l.evidence)),
            ("findings", self.episodes.lost),
            ("hosts_of_findings", self.episodes.untied),
            ("alone_over_limit", self.alone_full),
        ] {
            if n > 0 {
                s.lost.insert(why, n);
            }
        }
        let mut most: Vec<_> = self.often.values().collect();
        most.sort_unstable_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
        s.most = (most.into_iter().take(OFTEN_SHOWN))
            .map(|(name, n)| Often {
                signature: name.to_string(),
                events: *n,
            })
            .collect();
        s
    }

    /// Hosts and findings that are followed, if some that were active have had
    /// to be forgotten since this was last asked.
    pub fn full(&mut self) -> Option<usize> {
        let hosts: u64 = self.pools.iter().map(|p| p.lost.hosts).sum();
        let lost = hosts + self.episodes.lost + self.episodes.untied + self.alone_full;
        (std::mem::replace(&mut self.before, lost) != lost).then(|| {
            self.pools.iter().map(|p| p.held.len()).sum::<usize>() + self.episodes.all.len()
        })
    }

    fn count(&mut self, a: &Alert) {
        self.stats.events += 1;
        let severity = match a.severity {
            1 => "1",
            2 => "2",
            3 => "3",
            _ => "4_and_up",
        };
        *self.stats.by_severity.entry(severity).or_default() += 1;
        self.stats.followed += u64::from(a.followed);
        if let Some((_, n)) = self.often.get_mut(&a.id) {
            *n += 1;
            return;
        }
        let mut before = 0;
        if self.often.len() >= OFTEN {
            // The newcomer takes over the count of the rarest, so that what is
            // frequent is never missed.
            let least = self.often.iter().min_by_key(|(_, (l, n))| (*n, l.clone()));
            if let Some((id, n)) = least.map(|(id, x)| (*id, x.1)) {
                self.often.remove(&id);
                before = n;
            }
        }
        let label = a.label.as_str().into();
        self.often.insert(a.id, (label, before + 1));
    }

    /// Why a hit is no evidence about anybody, if so.
    pub fn no_evidence(&self, a: &Alert) -> Option<&'static str> {
        let among = |list: &[String]| list.iter().any(|c| c.eq_ignore_ascii_case(&a.category));
        match a.id {
            Id::Suricata(_, sid) if self.set.ignore.contains(&sid) => Some("ignored_signature"),
            Id::Suricata(..) if among(&self.set.ignore_categories) => Some("ignored_category"),
            _ if a.from.is_none() && a.to.is_none() => Some("no_host"),
            _ => None,
        }
    }

    /// Takes in a hit at the time `ts`; `latest` is the latest time known.
    pub fn alert(
        &mut self,
        a: &Alert,
        ts: i64,
        latest: i64,
        event: &Event,
        inside: impl Fn(IpAddr) -> bool,
        ignored: impl Fn(IpAddr) -> bool,
    ) -> Vec<Detection> {
        self.count(a);
        let among = |list: &[String]| list.iter().any(|c| c.eq_ignore_ascii_case(&a.category));
        if let Some(why) = self.no_evidence(a) {
            *self.stats.not_evidence.entry(why).or_default() += 1;
            return vec![];
        }
        let alone = a.severity <= self.set.alone_severity && among(&self.set.alone_categories);
        let window = self.window();
        let key = Key {
            id: a.id,
            from: a.from,
            to: a.to,
            slice: ts.div_euclid(window),
        };
        let shared: LazyCell<(Arc<str>, Arc<str>, Raw), _> = LazyCell::new(|| {
            let raw = keep(&event.raw, EVENT).into();
            (a.label.as_str().into(), a.category.as_str().into(), raw)
        });
        let is =
            |s: End, f: &dyn Fn(IpAddr) -> bool| matches!(s, Some(Subject::Address(a)) if f(a));
        let mut new = false;
        let mut ids: Vec<u64> = Vec::new();
        for (side, mac) in [a.from, a.to].into_iter().zip(a.macs) {
            if is(side, &ignored) {
                continue;
            }
            let near = is(side, &inside) || matches!(side, Some(Subject::Mac(_)));
            // Beyond a router the hardware address is that of the router.
            let mac = mac.filter(|_| near && mac != side);
            for s in [side, mac].into_iter().flatten() {
                let pool = &mut self.pools[usize::from(a.followed) * 2 + usize::from(near)];
                new |= pool.add(s, key, ts, latest, &self.set, || Hit {
                    first: ts,
                    last: ts,
                    events: 1,
                    severity: a.severity,
                    followed: a.followed,
                    alone,
                    label: shared.0.clone(),
                    category: shared.1.clone(),
                    connections: vec![],
                    raw: Some(shared.2.clone()),
                    order: 0,
                });
                if let Some(c) = a.connection
                    && let Some(h) = (pool.held.get_mut(&s)).and_then(|h| h.hits.get_mut(&key))
                    && h.connections.len() < CONNECTIONS
                    && !h.connections.contains(&c)
                {
                    h.connections.push(c);
                }
                ids.extend(self.episodes.by_subject.get(&s).into_iter().flatten());
            }
        }
        if alone {
            // The host inside: it is the one that needs a look. Of two, the
            // one that sent it.
            let ends = [a.from, a.to];
            let near = ends.into_iter().find(|s| is(*s, &inside)).flatten();
            let host = near.or(a.from).or(a.to);
            let host = host.filter(|s| !is(Some(*s), &ignored));
            ids.extend(host.and_then(|s| self.open_alone(s, a, ts, latest)));
        }
        ids.sort_unstable();
        ids.dedup();
        let this = LazyCell::new(|| Match {
            id: a.id,
            from: a.from,
            to: a.to,
            hit: Hit {
                first: ts,
                last: ts,
                events: 1,
                severity: a.severity,
                followed: a.followed,
                alone,
                label: shared.0.clone(),
                category: shared.1.clone(),
                connections: a.connection.into_iter().collect(),
                raw: Some(shared.2.clone()),
                order: 0,
            },
        });
        let mut out = Vec::new();
        for id in ids {
            let Some(e) = self.episodes.all.get_mut(&id) else {
                continue;
            };
            let (from, to) = e.reach(window);
            if !(from..=to).contains(&ts) || (e.rule == ALONE && !alone) {
                continue;
            }
            let rank = (a.severity, !a.followed);
            let worse = (e.worst.as_ref()).is_none_or(|w| rank < (w.hit.severity, !w.hit.followed));
            let e = if worse {
                let most = self.set.max_evidence_bytes / 2;
                self.episodes.keep_worst(id, &this, most);
                self.episodes.all.get_mut(&id)
            } else {
                Some(e)
            };
            if let Some(t) = e.and_then(|e| e.told.as_mut()) {
                t.more += usize::from(new);
                if a.severity >= t.worst && (!new || t.more < t.signatures) {
                    self.episodes.schedule(id, latest, window);
                    continue;
                }
            }
            out.extend(self.tell(id, latest, false));
        }
        out
    }

    fn open_alone(&mut self, s: Subject, a: &Alert, ts: i64, latest: i64) -> Option<u64> {
        let entity = s.to_string();
        if let Some(id) = self.find(ALONE, &entity, ts) {
            return Some(id);
        }
        let window = self.window();
        let (began, n) = &mut self.alone[usize::from(a.followed)];
        if latest.saturating_sub(*began) >= window {
            (*began, *n) = (latest, 0);
        }
        if *n >= self.set.max_alone {
            self.alone_full += 1;
            return None;
        }
        *n += 1;
        let episode = self.episode(ALONE, Confidence::Medium, entity, String::new(), ts);
        Some(self.open(episode, [s], latest))
    }

    /// The episode of an entity that a finding at this time belongs to. It
    /// takes in the time.
    fn find(&mut self, rule: &'static str, entity: &str, ts: i64) -> Option<u64> {
        let window = self.window().unsigned_abs();
        let ids = self.episodes.by_entity.get(&(rule, entity.to_string()))?;
        for id in ids {
            if let Some(e) = self.episodes.all.get_mut(id)
                && e.anchor.abs_diff(ts) < window
            {
                (e.from, e.to) = (e.from.min(ts), e.to.max(ts));
                return Some(*id);
            }
        }
        None
    }

    fn episode(
        &self,
        rule: &'static str,
        confidence: Confidence,
        entity: String,
        summary: String,
        ts: i64,
    ) -> Episode {
        Episode {
            rule,
            confidence,
            entity,
            summary,
            anchor: ts,
            from: ts,
            to: ts,
            about: BTreeSet::new(),
            connections: vec![],
            evidence: vec![],
            worst: None,
            told: None,
            due: None,
        }
    }

    fn open(&mut self, e: Episode, about: impl IntoIterator<Item = Subject>, latest: i64) -> u64 {
        let long_ago = self.long_ago(latest);
        let of_rule = self.episodes.by_rule.entry(e.rule).or_default();
        let oldest = of_rule.first().copied();
        if of_rule.len() >= (self.set.max_entities / 4).max(1)
            && let Some(old) = oldest
        {
            self.episodes.close(old, long_ago);
        }
        let all = &mut self.episodes;
        all.next += 1;
        let id = all.next;
        all.by_rule.entry(e.rule).or_default().insert(id);
        let key = (e.rule, e.entity.clone());
        all.by_entity.entry(key).or_default().push(id);
        all.bytes += e.bytes();
        all.all.insert(id, e);
        for s in about {
            all.tie(id, s, self.most_about, long_ago);
        }
        id
    }

    /// Takes in what another rule has found at the time `ts`, also when that
    /// is not reported again. `connection` is that of the event behind it.
    pub(crate) fn found(
        &mut self,
        f: &Found,
        ts: i64,
        latest: i64,
        connection: Option<u64>,
    ) -> Option<Detection> {
        together(f.rule)?;
        if f.about.is_empty() {
            return None;
        }
        let id = match self.find(f.rule, &f.entity, ts) {
            Some(id) => {
                let long_ago = self.long_ago(latest);
                for s in &f.about {
                    self.episodes.tie(id, *s, self.most_about, long_ago);
                }
                id
            }
            None => {
                let summary = clean(&f.summary, 300);
                let mut e = self.episode(f.rule, f.confidence, f.entity.clone(), summary, ts);
                let events = f.evidence.iter().take(OTHER_EVENTS);
                e.evidence = events.map(|v| keep(v, EVENT).into()).collect();
                if self.episodes.bytes + e.bytes() > self.set.max_evidence_bytes / 2 {
                    e.evidence.clear();
                }
                self.open(e, f.about.iter().copied(), latest)
            }
        };
        let e = self.episodes.all.get_mut(&id)?;
        if let Some(c) = connection
            && e.connections.len() < CONNECTIONS
            && !e.connections.contains(&c)
        {
            e.connections.push(c);
        }
        if e.told.is_some() {
            return None;
        }
        self.tell(id, latest, false)
    }

    /// The hits that belong to an episode, the worst first, and how many events
    /// around that time found no room.
    fn matches(&self, e: &Episode) -> (Vec<Match>, u64) {
        let window = self.window();
        let (from, to) = e.reach(window);
        let mut all: HashMap<Key, &Hit> = HashMap::new();
        let mut dropped = 0;
        for h in (e.about.iter()).flat_map(|s| self.pools.iter().filter_map(|p| p.held.get(s))) {
            let fits = |h: &Hit| h.first <= to && h.last >= from && (h.alone || e.rule != ALONE);
            // Both ends may be meant, and hold the same.
            all.extend(h.hits.iter().filter(|x| fits(x.1)).map(|(k, h)| (*k, h)));
            let slices = from.div_euclid(window)..=to.div_euclid(window);
            dropped = dropped.max(h.dropped.range(slices).map(|x| x.1).sum());
        }
        let mut sorted: Vec<(Key, &Hit)> = all.into_iter().collect();
        sorted.sort_unstable_by_key(|(k, h)| (h.first, k.slice, h.order));
        let mut merged: Vec<Match> = Vec::new();
        let mut at: HashMap<(Id, End, End), usize> = HashMap::new();
        for (k, h) in sorted {
            let i = *at.entry((k.id, k.from, k.to)).or_insert(merged.len());
            let Some(m) = merged.get_mut(i) else {
                merged.push(Match {
                    id: k.id,
                    from: k.from,
                    to: k.to,
                    hit: h.clone(),
                });
                continue;
            };
            let m = &mut m.hit;
            (m.last, m.events) = (m.last.max(h.last), m.events + h.events);
            if h.severity < m.severity {
                (m.severity, m.category) = (h.severity, h.category.clone());
            }
            m.followed |= h.followed;
            m.connections.extend(&h.connections);
        }
        if let Some(w) = &e.worst {
            let same = |m: &&mut Match| (m.id, m.from, m.to) == (w.id, w.from, w.to);
            match merged.iter_mut().find(same) {
                Some(m) => {
                    if w.hit.severity < m.hit.severity {
                        m.hit.severity = w.hit.severity;
                        m.hit.category = w.hit.category.clone();
                    }
                    m.hit.followed |= w.hit.followed;
                    m.hit.connections.extend(&w.hit.connections);
                    m.hit.raw = w.hit.raw.clone().or(m.hit.raw.take());
                }
                None => merged.push(w.clone()),
            }
        }
        merged.sort_by(|a, b| {
            let of = |m: &Match| (m.hit.severity, !m.hit.followed, m.hit.first);
            of(a).cmp(&of(b)).then_with(|| {
                let more = |m: &Match| (m.hit.label.clone(), m.from, m.to);
                more(a).cmp(&more(b))
            })
        });
        (merged, dropped)
    }

    /// Makes the detection of an episode, if there is something new to tell.
    fn tell(&mut self, id: u64, latest: i64, last: bool) -> Option<Detection> {
        let e = self.episodes.all.get(&id)?;
        let (found, dropped) = self.matches(e);
        let worst = found.first()?;
        let severity = worst.hit.severity;
        if let Some(t) = e.told.as_ref().filter(|_| !last)
            && severity >= t.worst
            && found.len() < t.signatures * 2
        {
            // Those that are kept are no more than before.
            let window = self.window();
            if let Some(t) = self.episodes.all.get_mut(&id).and_then(|e| e.told.as_mut()) {
                t.more = 0;
            }
            self.episodes.schedule(id, latest, window);
            return None;
        }
        let told = self.told(e, &found, dropped);
        let d = self.detection(e, &found, &told);
        let first = e.told.is_none();
        let e = self.episodes.all.get_mut(&id)?;
        e.told = Some(told);
        self.episodes
            .keep_worst(id, &found[0], self.set.max_evidence_bytes / 2);
        if !first {
            self.stats.updates += 1;
        }
        Some(d)
    }

    /// What there is to say now, and no less than was said before.
    fn told(&self, e: &Episode, found: &[Match], dropped: u64) -> Told {
        let kinds: HashSet<Id> = found.iter().map(|m| m.id).collect();
        let mut same = found.iter().flat_map(|m| &m.hit.connections);
        let strong = found.iter().any(|m| m.hit.followed && m.hit.severity <= 2);
        let confidence = match (e.confidence, strong) {
            (Confidence::High, true) => Confidence::High,
            (_, true) | (Confidence::High, false) => Confidence::Medium,
            _ => Confidence::Low,
        };
        let mut now = Told {
            signatures: found.len(),
            kinds: kinds.len(),
            events: found.iter().map(|m| m.hit.events).sum::<u64>() + dropped,
            dropped,
            worst: found[0].hit.severity,
            confidence,
            followed: found.iter().any(|m| m.hit.followed),
            same: e.rule != ALONE && same.any(|c| e.connections.contains(c)),
            names: vec![],
            more: 0,
        };
        // The worst, then what was named before, then the others.
        let before = e.told.iter().flat_map(|t| &t.names);
        let labels = found.iter().map(|m| &m.hit.label);
        for l in labels.clone().take(1).chain(before).chain(labels) {
            if now.names.len() < self.shown && !now.names.contains(l) {
                now.names.push(l.clone());
            }
        }
        if let Some(t) = &e.told {
            now.signatures = now.signatures.max(t.signatures);
            now.kinds = now.kinds.max(t.kinds);
            now.events = now.events.max(t.events);
            now.dropped = now.dropped.max(t.dropped);
            now.worst = now.worst.min(t.worst);
            now.followed |= t.followed;
            now.same |= t.same;
            if rank(t.confidence) > rank(now.confidence) {
                now.confidence = t.confidence;
            }
        }
        now
    }

    fn detection(&self, e: &Episode, found: &[Match], told: &Told) -> Detection {
        let worst = &found[0];
        let secs = self.set.window_secs;
        let category = match &*worst.hit.category {
            "" => String::new(),
            c => format!("{c}, "),
        };
        let mut summary = if e.rule == ALONE {
            format!("{}: ", e.entity)
        } else {
            format!("{}; within {secs} s of that ", e.summary)
        };
        summary += &format!(
            "{} hits of {} signatures, the worst: {} ({category}severity {}) from {} to {}",
            told.events,
            told.kinds,
            worst.hit.label,
            worst.hit.severity,
            end(worst.from),
            end(worst.to),
        );
        if told.same {
            summary += ", in the same connection";
        }
        if !told.followed {
            summary += "; no connection was followed, so the addresses may be forged";
        } else if !worst.hit.followed {
            summary +=
                "; the worst is not from a followed connection, so its addresses can be made up";
        }
        if told.dropped > 0 {
            summary += "; there were more kinds than could be kept";
        }
        let mut bytes = 0;
        let hits = found.iter().filter_map(|m| m.hit.raw.as_ref());
        let evidence = (e.evidence.iter().chain(hits))
            .take(self.shown)
            .take_while(|r| {
                bytes += r.len();
                bytes <= MAX_SHOWN
            });
        Detection {
            rule: together(e.rule).unwrap_or(ALONE),
            confidence: told.confidence,
            entity: e.entity.clone(),
            ts_micros: e.anchor,
            summary,
            counted: "signatures between two hosts",
            observed: told.signatures,
            threshold: 1,
            window_secs: secs,
            weight: vec![
                u64::from(u8::MAX - told.worst),
                told.followed.into(),
                told.same.into(),
                told.events,
                told.kinds as u64,
                told.dropped,
            ],
            values: told.names.iter().map(|n| n.to_string()).collect(),
            evidence: evidence.map(parsed).collect(),
        }
    }

    /// Detections that have grown and whose time is over, or all that have.
    pub fn grown(&mut self, latest: i64, all: bool) -> Vec<Detection> {
        let mut out = Vec::new();
        while let Some((due, id)) = self.episodes.due.first().copied() {
            if due > latest && !all {
                break;
            }
            self.episodes.due.pop_first();
            if let Some(e) = self.episodes.all.get_mut(&id) {
                e.due = None;
            }
            out.extend(self.tell(id, latest, true));
        }
        out
    }
}
