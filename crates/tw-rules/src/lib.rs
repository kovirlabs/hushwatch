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
//! | `late_events` | one of these had many events that came too late to tell whether they belong together | medium |
//! | `signature` | a signature hit of a kind that counts by itself; see `signatures.rs` | medium, low if the sender can be forged |
//! | `signature_and_...` | a signature hit and one of the above, or a new or rare message, about the same host within a window | that of the other, see `signatures.rs` |
//! | `table_full` | more sources, accounts or targets at once than a window can follow, so that another finding may have been missed | medium |
//!
//! Time is the events' own, so the same input gives the same detections. An
//! event from the future is the exception; see [`Rules::see`].
//!
//! Several sources report the same connection. Each direction of it counts
//! once, at the time it began. An answer does not count, but only evidence
//! makes something an answer: a tool that saw the other side begin, the other
//! direction seen earlier, or a broadcast that asked for it. Ports are no
//! evidence, since whoever scans chooses his own; what only looks like an
//! answer waits for evidence, and without any is counted by itself, as is a
//! connection that was under way when it was first seen. No source
//! is ahead of the others, so that the rest still count when one falls silent.
//!
//! A connection is told when it ends, so events can be hours late. They are
//! judged among those of their own time; see `window.rs`.
//!
//! Memory is bounded, so a flood that is large enough can always push out
//! what the rules know of somebody else. It cannot do so unseen: that is what
//! `table_full` is for.

#![forbid(unsafe_code)]

mod config;
mod known;
mod signatures;
mod window;

pub use config::Config;
use config::Threshold;
pub use signatures::{Settings as SignatureSettings, SignatureHit, Stats as SignatureStats};

use known::{Counted, Known, Report, Verdict};
use serde::Serialize;
use serde_json::{Value, json};
use signatures::{Alert, Signatures, Subject, connection};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::hash::{DefaultHasher, Hash, Hasher};
use std::net::IpAddr;
use std::sync::Arc;
use tw_event::{Event, Flow, Source, came_from, clean, proto};
use tw_key::EntityId;
use tw_window::{Limits, Lost};
use window::{Hit, Window};

const SECOND: i64 = 1_000_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Confidence {
    /// Worth a look, and often nothing.
    Low,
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
    /// What else says how much is behind it, each the more the worse. A later
    /// version of the same detection may have less after a restart.
    pub weight: Vec<u64>,
    /// The things counted, as many as `evidence_max`.
    pub values: Vec<String>,
    /// Original events, one per value, as many as were kept. Of a very large
    /// one only the start.
    pub evidence: Vec<Value>,
}

/// Types of OpenCanary's events that prove who somebody is: he tried to sign in
/// (SSH, MySQL, SQL Server twice) with an account name, for which he first had
/// to receive what the canary answered. `tw-respond` has a list of its own and
/// says there why no other evidence is enough, and which names are.
pub const PROVEN: [i64; 4] = [4002, 8001, 9001, 9002];

/// In the summary of a sweep that counted packets nobody was seen to ask for.
const UNASKED: &str = "with no question or beginning seen";

impl Detection {
    /// Whether this is a sweep in which only questions of the host itself were counted.
    /// The other kind counts what may be answers to questions that nobody saw, and says
    /// little about what the host does.
    pub fn is_sweep_of_questions(&self) -> bool {
        matches!(self.rule, "host_sweep" | "port_sweep") && !self.summary.contains(UNASKED)
    }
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
    pub signatures: SignatureStats,
}

/// An event as text: far smaller than as a parsed value.
type Raw = Arc<str>;

pub struct Rules {
    cfg: Config,
    spraying: Window<IpAddr, String>,
    stuffing: Window<String, IpAddr>,
    hosts: Window<IpAddr, IpAddr>,
    ports: Window<(IpAddr, IpAddr), (u8, u16)>,
    /// Traffic nobody asked for: hosts by source and port, hosts by source,
    /// and ports.
    unasked_hosts_port: Window<(IpAddr, u8, u16), IpAddr>,
    unasked_hosts: Window<IpAddr, IpAddr>,
    unasked_ports: Window<(IpAddr, IpAddr), (u8, u16)>,
    known: Known,
    signatures: Signatures,
    waiting: VecDeque<Waiting>,
    /// The latest time any event has told of.
    latest: i64,
    /// When each finding was last reported, and how large it was.
    reported: HashMap<(&'static str, String), (i64, usize)>,
    /// The latest believable time of an event, and this machine's time when
    /// it was seen.
    clock: Option<(i64, i64)>,
    /// Entities each window had lost when that was last looked at.
    lost: [u64; WINDOWS],
    stats: Stats,
}

const WINDOWS: usize = 7;

/// Something that may be an answer, until there has been time to hear of the
/// question.
struct Waiting {
    until: i64,
    ts: i64,
    report: Report,
    under_way: bool,
    raw: Raw,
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
    /// The hosts it is about, for signature hits to match.
    about: Vec<Subject>,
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
    let data = &e.raw["data"];
    [
        (data, came_from::CONNECTION[0]),
        (data, came_from::WINDOWS_SIGN_IN),
        (&e.raw, "src_host"),
    ]
    .iter()
    .find_map(|(v, p)| text(v, p)?.parse().ok())
    .map(folded)
}

/// Who did what an event tells of, and in brackets what else helps to find the
/// device. Names are chosen by the device: they are shown shortened and
/// escaped, and only say who it is when nothing else does.
fn culprit(e: &Event) -> (Option<String>, String) {
    let c = e.client.clone().unwrap_or_default();
    let addr = source_of(e).or(c.addr);
    let name = [&c.host_name, &c.alias].into_iter().flatten().next();
    let id = match (addr, c.mac, name) {
        (Some(a), ..) => EntityId::address(a).to_string(),
        (None, Some(m), _) => EntityId::Mac(m).to_string(),
        (None, None, Some(n)) => {
            let n = format!("{:?}", short(&n.to_lowercase()));
            let id = EntityId::Claimed(n.trim_matches('"').to_string());
            return (Some(id.to_string()), String::new());
        }
        (None, None, None) => return (None, String::new()),
    };
    let shown = |n: &String| {
        let more = if n.chars().count() > 40 { "..." } else { "" };
        format!("{:?}{more}", n.chars().take(40).collect::<String>())
    };
    let mac = c.mac.filter(|_| addr.is_some());
    let alias = c.alias.as_ref().filter(|a| c.host_name.as_ref() != Some(a));
    let about: Vec<String> = [
        mac.map(|m| EntityId::Mac(m).to_string()),
        (c.host_name.as_ref()).map(|n| format!("calls itself {}", shown(n))),
        alias.map(|n| format!("in UniFi {}", shown(n))),
    ]
    .into_iter()
    .flatten()
    .collect();
    if about.is_empty() {
        return (Some(id), String::new());
    }
    (Some(id), format!(" ({})", about.join(", ")))
}

/// The device behind [`culprit`], by all that can be matched. Not by name.
fn who_is(e: &Event) -> Vec<Subject> {
    let c = e.client.clone().unwrap_or_default();
    let addr = source_of(e).or(c.addr).and_then(Subject::address);
    let mac = c.mac.and_then(Subject::mac);
    addr.into_iter().chain(mac).collect()
}

/// First port of the range clients take their own port from. Linux starts
/// at 32768; Windows and macOS at 49152.
const EPHEMERAL: u16 = 32768;

/// What the report of a connection says about who began it.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Began {
    /// The source saw the first side begin.
    First,
    /// It did not see the beginning, or does not say. The first side is the
    /// one that was heard first.
    Unknown,
    /// Data went both ways, but nobody saw the beginning: a connection from
    /// before the sensor was started.
    UnderWay,
}

/// The flow with the side first that began it, or was heard first.
fn sides(e: &Event, mut f: Flow) -> (Flow, Began) {
    let r = &e.raw;
    let known = |b| if b { Began::First } else { Began::Unknown };
    let flags = |p| text(r, p).and_then(|x| u8::from_str_radix(x, 16).ok());
    let began = match (e.source, f.proto, r["history"].as_str()) {
        (Source::Zeek, _, None) => Began::First,
        // Capital letters are the first side's: S is its opening packet, H one
        // that answers such a packet, D data. Small ones are the other's.
        (Source::Zeek, proto::TCP, Some(h)) if h.contains('S') => Began::First,
        // Data both ways, which nobody sends who was only knocked at. If the
        // other side has accepted, this one had asked.
        (Source::Zeek, proto::TCP, Some(h)) if h.contains('D') && h.contains('d') => {
            if h.contains('h') {
                Began::First
            } else {
                Began::UnderWay
            }
        }
        // Zeek has turned it around, only because of the ports. The small
        // letters are from who was heard first, and h proves nothing: anyone
        // can send a SYN-ACK.
        (Source::Zeek, _, Some(h)) if h.contains('^') => {
            std::mem::swap(&mut f.src_ip, &mut f.dst_ip);
            std::mem::swap(&mut f.src_port, &mut f.dst_port);
            Began::Unknown
        }
        (Source::Zeek, proto::TCP, _) => Began::Unknown,
        (Source::Zeek, _, Some(h)) => known(h.contains('d')),
        (Source::Suricata, proto::TCP, _) => {
            let (a, b) = (flags("tcp.tcp_flags_ts"), flags("tcp.tcp_flags_tc"));
            match (a.unwrap_or(0), b.unwrap_or(0)) {
                (a, _) if a & 0x02 != 0 => Began::First,
                (a, b) if a & b & 0x08 != 0 => Began::UnderWay,
                _ => Began::Unknown,
            }
        }
        (Source::Suricata, _, _) => {
            known(r["flow"]["pkts_toclient"].as_u64().is_some_and(|n| n > 0))
        }
        // An opening packet that nobody answered.
        (Source::Flowlanes, proto::TCP, _) => {
            let bits = r["fields"]["tcpControlBits"].as_u64();
            known(bits.is_some_and(|b| b & 0x12 == 0x02))
        }
        _ => Began::Unknown,
    };
    (f, began)
}

/// Whether this ICMP message neither asks a host nor answers one: errors, which
/// nobody answers, and looking for neighbours, which routers do all the time
/// and which is what ARP is for IPv4. This is what the message is, not a guess.
/// Requests are echo, router solicitation, timestamp, information, mask and
/// extended echo; for IPv6 echo, node information and extended echo.
fn no_request(f: &Flow) -> bool {
    let requests: &[u8] = if f.proto == proto::ICMP6 {
        &[128, 139, 160]
    } else {
        &[8, 10, 13, 15, 17, 42]
    };
    f.icmp.is_some_and(|i| !requests.contains(&i.icmp_type)) && !known::icmp_answer(f)
}

/// Packets of the first side, as far as told.
fn packets(e: &Event) -> u64 {
    let n = match e.source {
        Source::Zeek => &e.raw["orig_pkts"],
        Source::Suricata => &e.raw["flow"]["pkts_toserver"],
        _ => &e.raw["fields"]["packetDeltaCount"],
    };
    n.as_u64().unwrap_or(1).max(1)
}

/// Whether the ports are those of a server that answers a client.
fn looks_like_answer(f: &Flow) -> bool {
    if f.icmp.is_some() {
        return known::icmp_answer(f);
    }
    match (f.proto, f.src_port, f.dst_port) {
        // DHCP.
        (proto::UDP, Some(67), Some(68)) | (proto::UDP, Some(547), Some(546)) => true,
        (_, Some(a), Some(b)) => (a < 1024 && b >= 1024) || (a < EPHEMERAL && b >= EPHEMERAL),
        _ => false,
    }
}

/// Whether they are those of a client that asks a server.
fn looks_like_question(f: &Flow) -> bool {
    let turned = Flow {
        src_port: f.dst_port,
        dst_port: f.src_port,
        ..*f
    };
    match f.icmp {
        Some(_) => !looks_like_answer(f),
        None => f.src_port.is_none() || looks_like_answer(&turned),
    }
}

/// Whether the event is somebody using a name. Others only repeat it: an alert
/// or a file goes from server to client, and a certificate belongs to nobody.
fn uses_name(e: &Event) -> bool {
    match e.source {
        Source::Zeek => matches!(e.kind.as_str(), "dns" | "ssl" | "http"),
        Source::Suricata => matches!(e.kind.as_str(), "dns" | "tls" | "http"),
        _ => true,
    }
}

impl Rules {
    pub fn new(cfg: Config) -> Rules {
        let l = &cfg.limits;
        fn window<K, V>(cfg: &Config, t: Threshold, factor: usize, share: usize) -> Window<K, V>
        where
            K: Clone + Eq + Hash + Ord,
            V: Clone + Eq + Hash + Ord,
        {
            let l = &cfg.limits;
            let most = l.max_values.min(l.max_total_values);
            let threshold = t.threshold.saturating_mul(factor).min(most);
            let max = Limits {
                keys: l.max_entities,
                close: threshold.div_ceil(2).max(2),
                values: l.max_values,
                total: (l.max_total_values / share).max(threshold),
                evidence: cfg.evidence_max,
                bytes: l.max_evidence_bytes / share,
            };
            Window::new(threshold, t.window_secs * SECOND, max)
        }
        // Normally there is little that nobody asked for, so it gets a quarter
        // of the room.
        let more = cfg.unasked_factor;
        Rules {
            spraying: window(&cfg, cfg.spraying, 1, 1),
            stuffing: window(&cfg, cfg.stuffing, 1, 1),
            hosts: window(&cfg, cfg.host_sweep, 1, 1),
            ports: window(&cfg, cfg.port_sweep, 1, 1),
            unasked_hosts_port: window(&cfg, cfg.host_sweep, 1, 4),
            unasked_hosts: window(&cfg, cfg.host_sweep, more, 4),
            unasked_ports: window(&cfg, cfg.port_sweep, more, 4),
            known: Known::new(l.max_connections),
            signatures: Signatures::new(cfg.signatures.clone(), cfg.evidence_max, l.max_values),
            waiting: VecDeque::new(),
            latest: i64::MIN,
            reported: HashMap::new(),
            clock: None,
            lost: [0; WINDOWS],
            stats: Stats::default(),
            cfg,
        }
    }

    pub fn stats(&self) -> Stats {
        let mut s = self.stats.clone();
        s.signatures = self.signatures.stats();
        for (_, l, _, late) in self.windows() {
            // Being late for the live window is no loss.
            let Lost {
                values,
                keys,
                evidence,
                late: _,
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

    /// Name, losses, entities and late events of each window.
    fn windows(&self) -> [(&'static str, Lost, usize, u64); WINDOWS] {
        fn of<K, V>(name: &'static str, w: &Window<K, V>) -> (&'static str, Lost, usize, u64)
        where
            K: Clone + Eq + Hash + Ord,
            V: Clone + Eq + Hash + Ord,
        {
            (name, w.live.lost, w.live.keys(), w.late)
        }
        [
            of("spraying", &self.spraying),
            of("stuffing", &self.stuffing),
            of("host_sweep", &self.hosts),
            of("port_sweep", &self.ports),
            of("host_sweep", &self.unasked_hosts_port),
            of("host_sweep", &self.unasked_hosts),
            of("port_sweep", &self.unasked_ports),
        ]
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
        if self.is_ahead(ts, now) {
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

    fn is_ahead(&self, ts: i64, now: i64) -> bool {
        ts > now.saturating_add(self.cfg.max_ahead_secs * SECOND)
    }

    /// Whether somebody touches a canary with this event.
    pub fn is_canary(&self, e: &Event) -> bool {
        self.canary(e).is_some()
    }

    /// The outside address that did what this event tells of, if the event
    /// proves that it was him. Not only when [`Rules::see`] reports it: whoever
    /// first knocks and then signs in is reported once, for the knock.
    pub fn proven(&self, e: &Event) -> Option<IpAddr> {
        let f = e.flow.filter(|f| f.proto == proto::TCP)?;
        let kind = e.raw["logtype"].as_i64()?;
        let a = folded(f.src_ip);
        let inside = self.cfg.internal.iter().any(|n| n.contains(&a));
        let fits =
            e.source == Source::Opencanary && PROVEN.contains(&kind) && !inside && !self.ignored(a);
        fits.then_some(a)
    }

    /// The signature hit in an event, if it is one that counts as evidence and nobody
    /// from `ignore_sources` began it. It is not noted here, and it does not matter
    /// whether [`Rules::see`] reports it.
    pub fn signature_hit(&self, e: &Event) -> Option<SignatureHit> {
        let a = Alert::read(e, self.signatures.settings())?;
        let ignored = a.began.is_some_and(|a| self.ignored(folded(a)));
        if ignored || self.signatures.no_evidence(&a).is_some() || self.is_canary(e) {
            return None;
        }
        let mut hit = a.hit(|a| self.cfg.internal.iter().any(|n| n.contains(&a)));
        hit.about.retain(|a| !self.ignored(*a));
        Some(hit)
    }

    /// Who failed to sign in at a machine that told of it itself, and the account as a
    /// number that says nothing else about it.
    ///
    /// Only what a Wazuh agent sends counts. Agent 000 is the manager: it tells of
    /// whatever reaches it over syslog, where anybody can write anything in the
    /// name of another. What an agent reads from others over the network is taken at the
    /// agent's word. Zeek only sees that a session was short.
    pub fn failed_at_itself(&self, e: &Event) -> Option<(IpAddr, u64)> {
        let agent = text(&e.raw, "agent.id")?;
        let itself = e.source == Source::Wazuh && agent.chars().any(|c| c != '0');
        if !itself || !self.failed_sign_in(e) || self.is_canary(e) {
            return None;
        }
        let EntityId::Account(account) = EntityId::account(e.account.as_deref()?)? else {
            return None;
        };
        let who = source_of(e).filter(|a| !self.ignored(*a))?;
        let mut h = DefaultHasher::new();
        account.hash(&mut h);
        Some((who, h.finish()))
    }

    /// Looks at one event. `now` is the time by this machine's clock, in
    /// microseconds since 1970; it only matters for events dated after it.
    pub fn see(&mut self, e: &Event, now: i64) -> Vec<Detection> {
        self.stats.events += 1;
        let Some(ts) = e.ts_micros else {
            return self.skip("no_time");
        };
        self.stats.clock_ahead += u64::from(self.is_ahead(ts, now));
        let believed = self.believable(ts, now);
        // It cannot have ended later than now, whatever it says.
        let told = believed.max(believed.and(e.end_micros).map(|t| t.min(now)));
        self.latest = self.latest.max(told.unwrap_or(i64::MIN));
        let mut out = self.judge_waiting(false);
        out.extend(self.look(e, believed, now));
        out.extend(self.signatures.grown(self.latest, false));
        out
    }

    /// Takes in that an event that was seen has a message its source has never
    /// or hardly sent (`rule`, as it is reported elsewhere), so that signature
    /// hits on the hosts it names can be matched with it.
    pub fn message(
        &mut self,
        rule: &'static str,
        message: &str,
        e: &Event,
        now: i64,
    ) -> Vec<Detection> {
        // A sensor's hit is no second opinion on itself.
        if source_of(e).is_some_and(|a| self.ignored(a))
            || Alert::read(e, self.signatures.settings()).is_some()
        {
            return vec![];
        }
        let Some(ts) = e.ts_micros.and_then(|t| self.believable(t, now)) else {
            return vec![];
        };
        let client = e.client.clone().unwrap_or_default();
        // The agent's address is known to the manager. That of a syslog sender
        // is not used: it is the gateway for all it tells of others.
        let agent = text(&e.raw, "agent.ip").and_then(|a| a.parse().ok());
        let ends = e.flow.map(|f| [f.src_ip, f.dst_ip]);
        let about: Vec<Subject> = (source_of(e).into_iter())
            .chain(client.addr)
            .chain(ends.into_iter().flatten())
            .chain(agent)
            .filter(|a| !self.ignored(*a))
            .filter_map(Subject::address)
            .chain(client.mac.and_then(Subject::mac))
            .collect();
        let Some(who) = about.first() else {
            return vec![];
        };
        let how = if rule == "rare_message" {
            "hardly seen lately"
        } else {
            "never seen before"
        };
        let f = Found {
            rule,
            confidence: Confidence::Low,
            entity: who.to_string(),
            summary: format!("a message {how} names {who}: {}", clean(message, 160)),
            counted: "",
            threshold: 1,
            window_secs: 0,
            observed: 1,
            values: vec![],
            evidence: vec![parsed(&self.raw(e))],
            about,
        };
        let d = self.signatures.found(&f, ts, self.latest, connection(e));
        self.counted(d.into_iter().collect())
    }

    fn ignored(&self, a: IpAddr) -> bool {
        self.cfg.ignore_sources.iter().any(|n| n.contains(&a))
    }

    /// Counts detections about signatures by rule.
    fn counted(&mut self, all: Vec<Detection>) -> Vec<Detection> {
        for d in &all {
            *self.stats.detections.entry(d.rule).or_default() += 1;
        }
        all
    }

    /// Judges what still waits for a report of the question. Call it when
    /// there are no more events.
    pub fn finish(&mut self) -> Vec<Detection> {
        let mut out = self.judge_waiting(true);
        out.extend(self.signatures.grown(self.latest, true));
        out
    }

    fn look(&mut self, e: &Event, believed: Option<i64>, now: i64) -> Vec<Detection> {
        // The kit judges and tells what happened at a decoy itself, and its lines
        // have account names that must not get into a report.
        if e.source == Source::Decoys {
            return self.skip("decoy_kit");
        }
        let alert = Alert::read(e, self.signatures.settings());
        // An answer to one of your own scanners is not the doing of who gave it,
        // and what somebody else did to a scanner is not the scanner's.
        let by = alert.as_ref().map_or_else(|| source_of(e), |a| a.began);
        if by.is_some_and(|a| self.ignored(a)) {
            return self.skip("ignored_source");
        }
        let mut found: Vec<Found> = Vec::new();
        if self.asks_for_others(e) {
            return self.skip("resolver");
        }
        let canary = self.canary(e);
        // Nothing has told the time yet: only a rule without a window can
        // look at it. The next event that can be believed changes that.
        let ts = match (believed, &canary) {
            (Some(t), _) => t,
            (None, Some(_)) => now,
            (None, None) => return self.skip("no_believable_time"),
        };
        let failed = canary.is_none() && self.failed_sign_in(e);
        // A canary is no evidence for itself.
        let alert = alert.filter(|_| canary.is_none());
        let looked = canary.is_some() || failed || alert.is_some() || self.is_connection(e);
        found.extend(canary);
        let mut out = alert.map_or(vec![], |a| self.signature(&a, e, ts));
        if failed && !self.sign_in(e, ts, &mut found) {
            self.skip("sign_in_without_source_or_account");
            return out;
        }
        if self.is_connection(e)
            && let Err(why) = self.recon(e, ts, now, &mut found)
        {
            return self.skip(why);
        }
        if !looked {
            return self.skip("not_relevant");
        }
        self.table_full(&mut found);
        let of = if found.is_empty() {
            None
        } else {
            connection(e)
        };
        out.extend(self.tell(found, ts, of));
        out
    }

    fn signature(&mut self, a: &Alert, e: &Event, ts: i64) -> Vec<Detection> {
        let within = |nets: &[ipnet::IpNet], a: IpAddr| nets.iter().any(|n| n.contains(&a));
        let (inside, ignored) = (&self.cfg.internal, &self.cfg.ignore_sources);
        let d = self.signatures.alert(
            a,
            ts,
            self.latest,
            e,
            |a| within(inside, a),
            |a| within(ignored, a),
        );
        self.counted(d)
    }

    /// Reports findings, and what signature hits there are to go with them.
    fn tell(&mut self, found: Vec<Found>, ts: i64, of: Option<u64>) -> Vec<Detection> {
        let mut out = Vec::new();
        for f in found {
            // Also when it is only a repeat, which may be about more hosts.
            let more = self.signatures.found(&f, ts, self.latest, of);
            out.extend(self.report(f, ts));
            out.extend(self.counted(more.into_iter().collect()));
        }
        out
    }

    /// The event as kept for evidence.
    fn raw(&self, e: &Event) -> Raw {
        keep(&e.raw, self.cfg.limits.max_event_bytes).into()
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
            weight: vec![],
            values: f.values,
            evidence: f.evidence,
        })
    }

    /// Says so when a window has had to forget an entity it was following.
    fn table_full(&mut self, found: &mut Vec<Found>) {
        let now = self.windows();
        for ((rule, lost, keys, _), before) in now.into_iter().zip(&mut self.lost) {
            let lost = lost.keys;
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
                about: vec![],
            });
        }
        if let Some(n) = self.signatures.full() {
            found.push(Found {
                rule: "table_full",
                confidence: Confidence::Medium,
                entity: "rule:signature".into(),
                summary: format!(
                    "signature hits: {n} hosts and findings are followed, and some that were active had to be forgotten or left out: a flood may be hiding something"
                ),
                counted: "hosts and findings",
                threshold: self.cfg.signatures.max_entities,
                window_secs: 0,
                observed: n,
                values: vec![],
                evidence: vec![],
                about: vec![],
            });
        }
    }

    // ---- 1: canary ----

    fn canary_name<'a>(&self, e: &'a Event) -> Option<&'a String> {
        let names = &self.cfg.canary.domains;
        let hit = |d: &&String| names.iter().any(|x| x.eq_ignore_ascii_case(d));
        e.domains.iter().filter(|_| uses_name(e)).find(hit)
    }

    /// Whether a resolver passes on somebody's question for a canary name.
    fn asks_for_others(&self, e: &Event) -> bool {
        let resolver = |a| self.cfg.canary.resolvers.iter().any(|n| n.contains(&a));
        e.kind == "dns" && source_of(e).is_some_and(resolver) && self.canary_name(e).is_some()
    }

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
        let domain = || Some(format!("canary name {}", self.canary_name(e)?));
        let rule = || {
            let id = text(&e.raw, "rule.id").filter(|_| e.source == Source::Wazuh)?;
            let hit = c.wazuh_rules.iter().any(|x| x == id);
            hit.then(|| format!("canary rule {id}"))
        };
        let what = what.or_else(account).or_else(domain).or_else(rule)?;
        let (who, about) = culprit(e);
        let (entity, summary) = match who {
            Some(who) => {
                let s = format!("{who}{about} touched {what}");
                (who, s)
            }
            None => {
                let host = short(e.host.as_deref().unwrap_or("unknown"));
                let host = EntityId::host(&host).map_or("host:unknown".into(), |h| h.to_string());
                let s = format!(
                    "{what} was touched, reported by {host}; the event does not say by whom"
                );
                (host, s)
            }
        };
        Some(Found {
            rule: "canary",
            confidence: Confidence::High,
            summary,
            entity,
            counted: "canary touches",
            threshold: 1,
            window_secs: 0,
            observed: 1,
            values: vec![what],
            evidence: vec![parsed(&self.raw(e))],
            about: who_is(e),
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
        let raw = self.raw(e);
        let clock = self.latest;
        let max = self.cfg.evidence_max;
        let who = EntityId::address(src).to_string();
        let t = self.cfg.spraying;
        let hit = (self.spraying).add(&src, ts, clock, account.clone(), raw.clone());
        found.extend(hit.map(|h| {
            let what = |n, s| format!("{who} failed to sign in to {n} accounts in {s} s");
            finding("spraying", &who, "accounts", t, h, max, what, |a| a.clone()).about(&[src])
        }));
        let who = format!("account:{account}");
        let t = self.cfg.stuffing;
        let hit = self.stuffing.add(&account, ts, clock, src, raw);
        found.extend(hit.map(|h| {
            let what = |n, s| format!("{who} failed to sign in from {n} sources in {s} s");
            let sources = h.values.clone();
            finding("stuffing", &who, "sources", t, h, max, what, |a| {
                a.to_string()
            })
            .about(&sources)
        }));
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

    fn recon(
        &mut self,
        e: &Event,
        ts: i64,
        now: i64,
        found: &mut Vec<Found>,
    ) -> Result<(), &'static str> {
        let Some(f) = e.flow else {
            return Err("not_relevant");
        };
        let (mut f, began) = sides(e, f);
        (f.src_ip, f.dst_ip) = (folded(f.src_ip), folded(f.dst_ip));
        // Not later than the time of day: a forged end would make every later
        // connection between these ports look like this one.
        let end = e.end_micros.map_or(ts, |t| t.min(now)).max(ts);
        let group = match f.dst_ip {
            IpAddr::V4(a) => a.is_multicast() || a.is_broadcast() || a.octets()[3] == 255,
            IpAddr::V6(a) => a.is_multicast(),
        };
        if group {
            if f.proto == proto::UDP {
                self.known.note_ask(&f, e.source, packets(e), ts, end);
            }
            return Err("multicast_or_broadcast");
        }
        if no_request(&f) {
            return Err("reply");
        }
        let report = Report {
            flow: f,
            begin: ts,
            end,
            sure: began == Began::First,
            source: e.source,
        };
        // Also from outside, since the inside may only be answering.
        self.known.note(&report);
        if !self.cfg.internal.iter().any(|n| n.contains(&f.src_ip)) {
            return Err("source_not_internal");
        }
        // Whoever looks like asking is counted, so there is nothing to wait
        // for. That can be wrong, but it hides nobody.
        let under_way = began == Began::UnderWay;
        if report.sure || (looks_like_question(&f) && !under_way) {
            if !report.sure && self.known.verdict(&report) == Verdict::Answered {
                return Err("reply");
            }
            let raw = self.raw(e);
            return self.reaches(&report, ts, raw, Counted::Yes, false, found);
        }
        self.waiting.push_back(Waiting {
            until: self.latest + self.cfg.unasked_wait_secs * SECOND,
            ts,
            report,
            under_way,
            raw: self.raw(e),
        });
        Ok(())
    }

    /// Judges what has waited long enough, or everything.
    fn judge_waiting(&mut self, all: bool) -> Vec<Detection> {
        let mut out = Vec::new();
        loop {
            let full = self.waiting.len() > self.cfg.limits.max_waiting;
            let due = |w: &Waiting| all || full || w.until <= self.latest;
            if !self.waiting.front().is_some_and(due) {
                return out;
            }
            let Some(w) = self.waiting.pop_front() else {
                return out;
            };
            let how = match self.known.verdict(&w.report) {
                Verdict::Answered => None,
                Verdict::Began => Some(Counted::Yes),
                Verdict::Unknown if w.under_way || looks_like_answer(&w.report.flow) => {
                    Some(Counted::Unasked)
                }
                Verdict::Unknown => Some(Counted::Yes),
            };
            let mut found = Vec::new();
            let r = match how {
                None => Err("reply"),
                Some(how) => self.reaches(&w.report, w.ts, w.raw, how, w.under_way, &mut found),
            };
            if let Err(why) = r {
                self.skip(why);
            }
            self.table_full(&mut found);
            out.extend(self.tell(found, w.ts, None));
        }
    }

    /// Counts that somebody inside reached out to a host and a port.
    #[allow(clippy::too_many_arguments)]
    fn reaches(
        &mut self,
        r: &Report,
        ts: i64,
        raw: Raw,
        how: Counted,
        under_way: bool,
        found: &mut Vec<Found>,
    ) -> Result<(), &'static str> {
        if !self.known.count(r, how) {
            return Err("same_connection");
        }
        let (src, dst, proto) = (r.flow.src_ip, r.flow.dst_ip, r.flow.proto);
        let who = EntityId::address(src).to_string();
        let unasked = how == Counted::Unasked;
        let from = match r.flow.src_port.filter(|_| unasked) {
            Some(p) => format!(" from port {p}, {UNASKED},"),
            None => String::new(),
        };
        let (clock, max) = (self.latest, self.cfg.evidence_max);
        // Browsing reaches many outside hosts; only inside hosts are counted
        // unless the configuration says otherwise.
        let inside = self.cfg.internal.iter().any(|n| n.contains(&dst));
        if self.cfg.host_sweep_external || inside {
            let mut t = self.cfg.host_sweep;
            let hit = if unasked {
                let port = (src, proto, r.flow.dst_port.unwrap_or(0));
                // After a restart of the sensor a hub is seen in the middle of
                // talking to all its devices, on one port.
                let one = if under_way {
                    None
                } else {
                    (self.unasked_hosts_port).add(&port, ts, clock, dst, raw.clone())
                };
                let any = (self.unasked_hosts).add(&src, ts, clock, dst, raw.clone());
                if one.is_none() {
                    t.threshold = self.unasked_hosts.threshold();
                }
                one.or(any)
            } else {
                self.hosts.add(&src, ts, clock, dst, raw.clone())
            };
            found.extend(hit.map(|h| {
                let what = |n, s| format!("{who} reached{from} {n} hosts in {s} s");
                finding("host_sweep", &who, "hosts", t, h, max, what, |a| {
                    a.to_string()
                })
                .about(&[src])
            }));
        }
        if let Some(port) = r.flow.dst_port {
            let mut t = self.cfg.port_sweep;
            let w = if unasked {
                t.threshold = self.unasked_ports.threshold();
                &mut self.unasked_ports
            } else {
                &mut self.ports
            };
            let hit = w.add(&(src, dst), ts, clock, (proto, port), raw);
            found.extend(hit.map(|h| {
                let what = |n, s| format!("{who} tried{from} {n} ports of {dst} in {s} s");
                let port = |(p, n): &(u8, u16)| format!("{p}/{n}");
                finding("port_sweep", &who, "ports", t, h, max, what, port).about(&[src])
            }));
        }
        Ok(())
    }
}

/// Makes a finding of a threshold that was reached. `what` says it in words,
/// given the number and the seconds.
#[allow(clippy::too_many_arguments)]
fn finding<V>(
    rule: &'static str,
    who: &str,
    counted: &'static str,
    t: Threshold,
    h: Hit<V>,
    max: usize,
    what: impl Fn(usize, i64) -> String,
    name: impl Fn(&V) -> String,
) -> Found {
    let mut bytes = 0;
    let evidence = h.evidence.iter().take(max).take_while(|e| {
        bytes += e.len();
        bytes <= MAX_SHOWN
    });
    let (rule, summary) = if h.late {
        let n = h.n;
        let s = format!(
            "{who}: {n} {counted} were reported too late to tell whether this is a {rule}; connections may have been held open to hide one"
        );
        ("late_events", s)
    } else {
        (rule, what(h.n, t.window_secs))
    };
    Found {
        rule,
        confidence: Confidence::Medium,
        entity: who.into(),
        summary,
        counted,
        threshold: t.threshold,
        window_secs: t.window_secs,
        observed: h.n,
        values: h.values.iter().take(max).map(name).collect(),
        evidence: evidence.map(parsed).collect(),
        about: vec![],
    }
}

impl Found {
    fn about(mut self, hosts: &[IpAddr]) -> Found {
        self.about = hosts.iter().filter_map(|a| Subject::address(*a)).collect();
        self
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

/// An event as it is kept for evidence: as text, and of one that is larger than
/// `max` bytes or deeply nested only the start.
pub fn keep(event: &Value, max: usize) -> String {
    let text = event.to_string();
    // What reads it later has limits on depth of its own.
    if text.len() <= max && !deeper(event, MAX_DEPTH) {
        return text;
    }
    // Escaping can double it.
    let start = start_of(&text, max / 3);
    json!({"cut": true, "bytes": text.len(), "start": start}).to_string()
}

/// What [`keep`] kept, as it is shown in a detection.
pub fn shown(kept: &str) -> Value {
    serde_json::from_str(kept).unwrap_or_else(|_| kept.into())
}

fn parsed(raw: &Raw) -> Value {
    shown(raw)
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
