//! Whose behaviour is followed, and what is counted of it.

use serde::{Deserialize, Serialize};
use std::fmt;
use std::net::IpAddr;

/// Longest name that is kept whole, in bytes.
const NAME: usize = 64;

/// Whose series it is. An address stands for whoever has it at that time; the
/// record of devices (`tw-device`) knows who that was.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Key {
    /// An address inside.
    Host(IpAddr),
    Account(String),
    /// A Wazuh agent.
    Agent(String),
    /// JA4 of a TLS client.
    Fingerprint(String),
    /// A capture tool, by its name in the configuration.
    Sensor(String),
    /// An address inside and one it asked.
    Pair(IpAddr, IpAddr),
    /// An account and the agent that reported it.
    AccountAt(String, String),
    /// A fingerprint and the address inside that it asked.
    FingerprintAt(String, IpAddr),
    /// A source, by its name in the configuration, and a kind of its events, such
    /// as Zeek's `dns`.
    Stream(String, String),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Host,
    Account,
    Agent,
    Fingerprint,
    Sensor,
    Pair,
    AccountAt,
    FingerprintAt,
    Stream,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Feature {
    /// Connections it began, answered or not.
    Connections,
    /// Those that nobody answered.
    Failed,
    /// Connections of others that it answered.
    Served,
    /// Bytes on the wire, in the hour in which the connection began.
    BytesOut,
    BytesIn,
    /// Names asked for at a DNS server.
    Queries,
    /// Different addresses asked. An estimate; see [`different`].
    Destinations,
    /// Alerts, whatever they say.
    Events,
    /// Failed sign-ins.
    Failures,
    /// Packets a capture tool has seen.
    Packets,
    /// TCP connections it began in which both sides sent data, in the hour in
    /// which they ended: only then does a tool write them down.
    Exchanges,
    /// Bytes sent to addresses outside, less a tenth of what came back on the same
    /// connection: a download needs acknowledgements, and these are no upload.
    /// Only connections in which both sides sent data.
    Uploaded,
    /// The same over anything else that was answered, such as UDP. A lone packet can
    /// fake the answer.
    UploadedLoosely,
}

/// Minutes of a slot. For each day it is kept in which slots something was seen
/// that a lone packet cannot fake: finer than hours, and small enough to keep for
/// as long as these.
pub(crate) const SLOT_MINUTES: i64 = 5;
/// Slots in a day.
pub(crate) const DAY_SLOTS: i64 = 1440 / SLOT_MINUTES;
/// Words of 64 bits for one set of slots.
pub(crate) const SLOT_WORDS: usize = (DAY_SLOTS as usize).div_ceil(64);

/// The sets of slots, by their number within a kind.
pub(crate) mod mark {
    /// Anything, for an agent and a stream. A capture tool said something.
    pub const THERE: usize = 0;
    /// A device took part in an exchange, by the time of its end.
    pub const TOOK_PART: usize = 0;
    /// It began one.
    pub const BEGAN: usize = 1;
    /// A DNS server answered it. Anybody can ask in its name.
    pub const LOOKUP: usize = 2;
    /// A pair: when exchanges began, and when they ended.
    pub const START: usize = 0;
    pub const END: usize = 1;
}

/// More sets of slots, by their number within a kind. They are kept by themselves,
/// and only if [`crate::QuietDevices`] is switched on.
pub(crate) mod sign {
    /// A device sent mDNS or SSDP to all others. A lone packet can fake it.
    pub const ANNOUNCED: usize = 0;
    /// A time server answered it. Anybody can ask in its name.
    pub const TIME: usize = 1;
    /// A pair: the second one is a time server that answered the first.
    pub const SERVER: usize = 0;
}

impl Kind {
    pub const ALL: [Kind; 9] = [
        Kind::Host,
        Kind::Account,
        Kind::Agent,
        Kind::Fingerprint,
        Kind::Sensor,
        Kind::Pair,
        Kind::AccountAt,
        Kind::FingerprintAt,
        Kind::Stream,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Kind::Host => "host",
            Kind::Account => "account",
            Kind::Agent => "agent",
            Kind::Fingerprint => "fingerprint",
            Kind::Sensor => "sensor",
            Kind::Pair => "pair",
            Kind::AccountAt => "account_at",
            Kind::FingerprintAt => "fingerprint_at",
            Kind::Stream => "stream",
        }
    }

    /// What is counted, in the order in which it is stored. Add only at the end.
    pub fn features(self) -> &'static [Feature] {
        use Feature::*;
        match self {
            Kind::Host => &[
                Connections,
                Failed,
                Served,
                BytesOut,
                BytesIn,
                Queries,
                Destinations,
                Exchanges,
                Uploaded,
                UploadedLoosely,
            ],
            Kind::Account => &[Events, Failures],
            Kind::Agent | Kind::Stream => &[Events],
            Kind::Fingerprint => &[Connections, Destinations],
            Kind::Sensor => &[Packets],
            Kind::Pair => &[Connections, BytesOut, Uploaded, UploadedLoosely],
            Kind::AccountAt => &[Events, Failures],
            Kind::FingerprintAt => &[Connections],
        }
    }

    /// How many sets of slots are kept; see [`mark`].
    pub(crate) fn marks(self) -> usize {
        match self {
            Kind::Host => 3,
            Kind::Pair | Kind::AccountAt => 2,
            Kind::Agent | Kind::Stream | Kind::Sensor => 1,
            Kind::Account | Kind::Fingerprint | Kind::FingerprintAt => 0,
        }
    }

    /// How many sets of slots there are of [`sign`].
    pub(crate) fn signs(self) -> usize {
        match self {
            Kind::Host => 2,
            Kind::Pair => 1,
            _ => 0,
        }
    }

    /// Pairs of any kind keep the times of their events instead of minutes.
    pub fn is_pair(self) -> bool {
        matches!(self, Kind::Pair | Kind::AccountAt | Kind::FingerprintAt)
    }
}

impl Feature {
    /// As it is written in files and orders, such as `bytes_out`.
    pub fn name(self) -> String {
        let v = serde_json::to_value(self).unwrap_or_default();
        v.as_str().unwrap_or_default().into()
    }

    pub fn from_name(s: &str) -> Option<Feature> {
        serde_json::from_value(s.into()).ok()
    }
}

impl Key {
    /// A device or an account as a person names it: an address, or what a report has in
    /// `entity`, such as `addr:10.0.0.1` or `account:ann`.
    pub fn from_entity(s: &str) -> Option<Key> {
        if let Some(a) = s.strip_prefix("account:") {
            // As it is stored, it was made safe already.
            let stored = numbered(a).then(|| a.to_string());
            return stored.or_else(|| name(a)).map(Key::Account);
        }
        let a: IpAddr = s.strip_prefix("addr:").unwrap_or(s).parse().ok()?;
        Some(Key::Host(a.to_canonical()))
    }

    pub fn kind(&self) -> Kind {
        match self {
            Key::Host(_) => Kind::Host,
            Key::Account(_) => Kind::Account,
            Key::Agent(_) => Kind::Agent,
            Key::Fingerprint(_) => Kind::Fingerprint,
            Key::Sensor(_) => Kind::Sensor,
            Key::Pair(..) => Kind::Pair,
            Key::AccountAt(..) => Kind::AccountAt,
            Key::FingerprintAt(..) => Kind::FingerprintAt,
            Key::Stream(..) => Kind::Stream,
        }
    }

    /// Whether two pairs have the same first half, and so share its places.
    pub(crate) fn same_owner(&self, o: &Key) -> bool {
        match (self, o) {
            (Key::Pair(a, _), Key::Pair(b, _)) => a == b,
            (Key::AccountAt(a, _), Key::AccountAt(b, _))
            | (Key::FingerprintAt(a, _), Key::FingerprintAt(b, _)) => a == b,
            _ => false,
        }
    }
}

impl fmt::Display for Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} ", self.kind().name())?;
        match self {
            Key::Host(a) => write!(f, "{a}"),
            Key::Account(s) | Key::Agent(s) | Key::Fingerprint(s) | Key::Sensor(s) => {
                f.write_str(s)
            }
            Key::Pair(a, b) => write!(f, "{a} > {b}"),
            Key::AccountAt(a, b) => write!(f, "{a} > {b}"),
            Key::FingerprintAt(a, b) => write!(f, "{a} > {b}"),
            Key::Stream(a, b) => write!(f, "{a} {b}"),
        }
    }
}

/// A number made of bytes. The same in every version and on every machine, since
/// it is stored; it is no protection against somebody who looks for two that
/// give the same.
pub(crate) fn mix(bytes: &[u8]) -> u64 {
    let mut h = 0xcbf2_9ce4_8422_2325u64;
    for b in bytes {
        h = (h ^ u64::from(*b)).wrapping_mul(0x0000_0100_0000_01b3);
    }
    h = (h ^ (h >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    h = (h ^ (h >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    h ^ (h >> 31)
}

/// Whether this ends as a name does that [`name`] had to change.
fn numbered(s: &str) -> bool {
    let n = s.rsplit_once('#').map(|x| x.1);
    n.is_some_and(|n| n.len() == 16 && n.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
}

/// A name a stranger chose, safe to store and to show: lower case, only letters,
/// digits and visible ASCII, and not too long. If that changed it, a number made
/// of the whole name follows, so that two names stay two. One that ends like this by
/// itself gets a number, too, or it could pass as another one.
pub(crate) fn name(s: &str) -> Option<String> {
    let s = s.trim();
    if s.is_empty() || s == "-" {
        return None;
    }
    // Before the rest, so that a long one does not cost much.
    let low = s.to_lowercase();
    let ok = |c: char| c.is_ascii_graphic() || c == ' ' || c.is_alphanumeric();
    if low.len() <= NAME && low.chars().all(ok) && !numbered(&low) {
        return Some(low);
    }
    let mut out = String::new();
    for c in low.chars().map(|c| if ok(c) { c } else { '\u{fffd}' }) {
        if out.len() + c.len_utf8() > NAME - 17 {
            break;
        }
        out.push(c);
    }
    Some(format!("{out}#{:016x}", mix(low.as_bytes())))
}

/// The bit of an address in a set of 64.
pub(crate) fn bit(a: IpAddr) -> u64 {
    let h = match a {
        IpAddr::V4(x) => mix(&x.octets()),
        IpAddr::V6(x) => mix(&x.octets()),
    };
    1 << (h >> 58)
}

/// How many different addresses have set these bits, by the share of the bits
/// that are still free (linear counting). From 64 bits: right within a few up to
/// about 60, rough up to 200, and never more than 266, which means "or more".
pub(crate) fn different(bits: u64) -> u64 {
    let free = f64::from(bits.count_zeros());
    if free < 1.0 {
        return 266;
    }
    (-64.0 * (free / 64.0).ln()).round() as u64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_of_strangers() {
        assert_eq!(name(" Bob "), Some("bob".into()));
        assert_eq!(name("-"), None);
        assert_eq!(name("j\u{fc}rgen"), Some("j\u{fc}rgen".into()));
        for bad in ["a\nb", "a\u{202e}b", "\u{1b}[2Jx", "a\u{200b}"] {
            let n = name(bad).unwrap();
            assert!(n.contains('#') && !n.contains(char::is_control), "{n:?}");
            assert_ne!(n, bad);
        }
        let long = |end: &str| name(&("x".repeat(5000) + end)).unwrap();
        assert!(long("a").len() <= NAME && long("a") != long("b"));
        assert!(name(&"\u{fc}".repeat(500)).unwrap().len() <= NAME);
    }

    /// What a report calls somebody leads back to him, whatever he is called, and nobody can
    /// be called as another one is stored.
    #[test]
    fn a_name_in_a_report_finds_its_account() {
        let long = "x".repeat(5000);
        let twins = [
            "a\tb",
            "a\u{a0}b",
            "a\u{202e}b",
            "a\u{fffd}b",
            "\u{1b}[2J",
            long.as_str(),
            "x$(reboot)",
            "it's",
            "a#b",
            "a#0123456789abcdef",
            "#0123456789abcdef",
            "a  b",
            "account:ann",
        ];
        let mut all: Vec<String> = twins.map(String::from).to_vec();
        for t in twins {
            let stored = name(t).unwrap();
            let k = Key::Account(stored.clone());
            assert_eq!(Key::from_entity(&crate::told::entity(&k)), Some(k), "{t:?}");
            all.push(stored);
        }
        // Whoever calls himself as another one is stored is somebody else.
        all.sort();
        all.dedup();
        let stored: std::collections::BTreeSet<_> = all.iter().map(|n| name(n)).collect();
        assert_eq!(stored.len(), all.len());
    }

    #[test]
    fn different_addresses_are_estimated() {
        let bits = |n: u32| {
            (0..n).fold(0, |b, i| {
                b | bit(IpAddr::from((0xc633_6400 + i).to_be_bytes()))
            })
        };
        assert_eq!(different(bits(0)), 0);
        assert_eq!(different(bits(1)), 1);
        for (n, off) in [(5, 1), (20, 4), (60, 15)] {
            let d = different(bits(n)) as i64;
            assert!((d - i64::from(n)).abs() <= off, "{n}: {d}");
        }
        assert_eq!(different(bits(5000)), 266);
    }

    #[test]
    fn stored_numbers_do_not_change() {
        // Worked out by hand in another language.
        assert_eq!(mix(b"hushwatch"), 13_875_801_695_036_023_910);
    }
}
