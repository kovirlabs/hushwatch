//! Which connections have been reported, and what is known about who began
//! them. Zeek, Suricata and the gateway all report the same ones, at different
//! times and not always from the same side. Community ID is the same for all of
//! them and for both directions.

use std::collections::{HashMap, HashSet};
use std::hash::Hash;
use std::net::{IpAddr, Ipv4Addr};
use tw_event::{Flow, Source, proto};
use tw_key::community_id;

/// Clocks of the tools differ a little, and so do their ideas of when a
/// connection began.
const SLACK: i64 = 5_000_000;
/// An answer to a broadcast comes within this time.
const ANSWER: i64 = 60_000_000;

/// Requests are added up for no longer than this.
const ASKING: i64 = 10 * ANSWER;
/// Hosts that a request can excuse answers to, however often it was sent.
const MAX_EXCUSED: usize = 1000;

/// The entries used last. Bounded: the older half is forgotten when the newer
/// is full.
struct Recent<K, V> {
    new: HashMap<K, V>,
    old: HashMap<K, V>,
    half: usize,
}

impl<K: Eq + Hash, V> Recent<K, V> {
    fn new(max: usize) -> Self {
        Recent {
            new: HashMap::new(),
            old: HashMap::new(),
            half: (max / 2).max(1),
        }
    }

    fn get(&self, k: &K) -> Option<&V> {
        self.new.get(k).or_else(|| self.old.get(k))
    }

    fn get_mut(&mut self, k: &K) -> Option<&mut V> {
        self.new.get_mut(k).or_else(|| self.old.get_mut(k))
    }

    fn put(&mut self, k: K, v: V) {
        if self.new.len() >= self.half && !self.new.contains_key(&k) {
            self.old = std::mem::take(&mut self.new);
        }
        self.new.insert(k, v);
    }
}

/// How a direction has been counted so far.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Counted {
    No,
    /// As traffic nobody asked for.
    Unasked,
    /// As reaching out.
    Yes,
}

const UNSEEN: i64 = i64::MAX;

/// Of the two directions, 1 is from the lower end (address, port).
#[derive(Clone)]
struct Seen {
    begin: i64,
    end: i64,
    /// Which side began it, if a tool saw that.
    sure: Option<usize>,
    counted: [Counted; 2],
    /// When each source saw each direction begin.
    begins: [[i64; 3]; 2],
}

/// One report of a connection. The first side of the flow is the one that sent
/// something, or, when `sure`, the one that began.
#[derive(Clone, Copy)]
pub struct Report {
    pub flow: Flow,
    pub begin: i64,
    pub end: i64,
    pub sure: bool,
    pub source: Source,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// This side began it.
    Began,
    /// The other side did.
    Answered,
    Unknown,
}

type Ask = (IpAddr, Option<u16>, Option<u16>);

/// A question to everybody, sent once or more.
#[derive(Clone)]
struct Asked {
    begin: i64,
    end: i64,
    /// How often, as each source tells.
    packets: [u64; 3],
    /// Who has got an answer.
    excused: HashSet<IpAddr>,
}

pub struct Known {
    seen: Recent<String, Seen>,
    /// Who has asked everybody, from which port and to which.
    /// The latest, and the one before: answers to that may still wait.
    asks: Recent<Ask, [Option<Asked>; 2]>,
}

/// Whether this ICMP message answers a request.
pub fn icmp_answer(f: &Flow) -> bool {
    let answers: &[u8] = if f.proto == proto::ICMP6 {
        &[129, 140, 161]
    } else {
        &[0, 14, 16, 18, 43]
    };
    f.icmp.is_some_and(|i| answers.contains(&i.icmp_type))
}

fn direction(f: &Flow) -> usize {
    usize::from((f.src_ip, f.src_port) < (f.dst_ip, f.dst_port))
}

fn column(s: Source) -> usize {
    match s {
        Source::Zeek => 0,
        Source::Suricata => 1,
        _ => 2,
    }
}

impl Known {
    pub fn new(max: usize) -> Known {
        Known {
            seen: Recent::new(max),
            asks: Recent::new(max / 10),
        }
    }

    fn find(&self, id: &String, r: &Report) -> Option<&Seen> {
        self.seen.get(id).filter(|b| {
            r.begin <= b.end.saturating_add(SLACK)
                && b.begin <= r.end.max(r.begin).saturating_add(SLACK)
        })
    }

    /// Takes in what a report says.
    pub fn note(&mut self, r: &Report) {
        // Without ports there is nothing to tell connections apart by.
        let Ok(id) = community_id(&r.flow) else {
            return;
        };
        let side = direction(&r.flow);
        let mut s = self.find(&id, r).cloned().unwrap_or(Seen {
            begin: r.begin,
            end: r.end,
            sure: None,
            counted: [Counted::No; 2],
            begins: [[UNSEEN; 3]; 2],
        });
        s.begin = s.begin.min(r.begin);
        s.end = s.end.max(r.end).max(r.begin);
        if r.sure && s.sure.is_none() {
            s.sure = Some(side);
        }
        let b = &mut s.begins[side][column(r.source)];
        *b = (*b).min(r.begin);
        self.seen.put(id, s);
    }

    /// Somebody asked everybody over UDP (a broadcast or multicast).
    pub fn note_ask(&mut self, f: &Flow, source: Source, packets: u64, begin: i64, end: i64) {
        let ask = (f.src_ip, f.src_port, f.dst_port);
        // Questions in quick succession are one long one.
        let same = |a: &Asked| {
            begin <= a.end.saturating_add(ANSWER)
                && end >= a.begin.saturating_sub(ANSWER)
                && begin <= a.begin.saturating_add(ASKING)
        };
        let [last, before] = self.asks.get(&ask).cloned().unwrap_or_default();
        let (mut a, before) = match last {
            Some(a) if same(&a) => (a, before),
            last => {
                let new = Asked {
                    begin,
                    end,
                    packets: [0; 3],
                    excused: HashSet::new(),
                };
                (new, last)
            }
        };
        a.begin = a.begin.min(begin);
        a.end = a.end.max(end).max(begin);
        let n = &mut a.packets[column(source)];
        *n = n.saturating_add(packets);
        self.asks.put(ask, [Some(a), before]);
    }

    /// Whether the flow answers such a question. Who has no address yet asks
    /// for one from `0.0.0.0` (DHCP), so then it is not known who asked, and
    /// each request excuses an answer to one host.
    fn answers_ask(&mut self, r: &Report) -> bool {
        let f = &r.flow;
        if f.proto != proto::UDP {
            return false;
        }
        let in_time = |a: &Asked| {
            r.begin >= a.begin.saturating_sub(SLACK) && r.begin <= a.end.saturating_add(ANSWER)
        };
        let ask = (f.dst_ip, f.dst_port, f.src_port);
        if (self.asks.get(&ask)).is_some_and(|a| a.iter().flatten().any(in_time)) {
            return true;
        }
        if (f.src_port, f.dst_port) != (Some(67), Some(68)) {
            return false;
        }
        let nobody = (Ipv4Addr::UNSPECIFIED.into(), f.dst_port, f.src_port);
        let Some(asked) = self.asks.get_mut(&nobody) else {
            return false;
        };
        asked.iter_mut().flatten().any(|a| {
            // Several sources tell of the same requests.
            let sent = a.packets.iter().max().map_or(0, |n| *n);
            let max = usize::try_from(sent).map_or(MAX_EXCUSED, |n| n.min(MAX_EXCUSED));
            in_time(a)
                && (a.excused.contains(&f.dst_ip)
                    || (a.excused.len() < max && a.excused.insert(f.dst_ip)))
        })
    }

    /// Who began it, by evidence alone. Times are only compared when one
    /// source saw both directions: clocks differ.
    pub fn verdict(&mut self, r: &Report) -> Verdict {
        let side = direction(&r.flow);
        let seen = community_id(&r.flow).ok();
        if let Some(s) = seen.as_ref().and_then(|id| self.find(id, r)) {
            if let Some(began) = s.sure {
                return if began == side {
                    Verdict::Began
                } else {
                    Verdict::Answered
                };
            }
            // Nobody answers an answer, so what came back was the request. The
            // times would not do: both are often in the same millisecond.
            if icmp_answer(&r.flow) && s.begins[1 - side].iter().any(|t| *t != UNSEEN) {
                return Verdict::Answered;
            }
            for (mine, other) in s.begins[side].iter().zip(&s.begins[1 - side]) {
                if *mine != UNSEEN && *other != UNSEEN && mine != other {
                    return if mine < other {
                        Verdict::Began
                    } else {
                        Verdict::Answered
                    };
                }
            }
        }
        if self.answers_ask(r) {
            return Verdict::Answered;
        }
        Verdict::Unknown
    }

    /// Whether this direction is to be counted now: not when it already was.
    /// Only the same direction counts as the same, since a report may have the
    /// sides wrong. A forgotten connection may be counted once more; the
    /// windows, which count different values, still count it once.
    pub fn count(&mut self, r: &Report, how: Counted) -> bool {
        let Ok(id) = community_id(&r.flow) else {
            return true;
        };
        let Some(mut s) = self.find(&id, r).cloned() else {
            return true;
        };
        let c = &mut s.counted[direction(&r.flow)];
        if *c >= how {
            return false;
        }
        *c = how;
        self.seen.put(id, s);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn report(port: u16) -> Report {
        Report {
            flow: Flow {
                src_ip: "10.0.0.1".parse().unwrap(),
                dst_ip: "10.0.0.2".parse().unwrap(),
                proto: 6,
                src_port: Some(port),
                dst_port: Some(80),
                icmp: None,
            },
            begin: 0,
            end: 0,
            sure: true,
            source: Source::Zeek,
        }
    }

    fn news(k: &mut Known, r: &Report) -> bool {
        k.note(r);
        k.count(r, Counted::Yes)
    }

    #[test]
    fn memory_is_bounded() {
        let mut k = Known::new(10);
        for p in 0..1000 {
            assert!(news(&mut k, &report(p)));
            assert!(!news(&mut k, &report(p)));
            assert!(k.seen.new.len() + k.seen.old.len() <= 10);
        }
        // The last few are remembered, the first are not.
        assert!(!news(&mut k, &report(996)));
        assert!(news(&mut k, &report(0)));
    }

    #[test]
    fn a_direction_is_only_hidden_by_itself_or_by_who_saw_the_beginning() {
        let turned = |mut r: Report| {
            let f = &mut r.flow;
            std::mem::swap(&mut f.src_ip, &mut f.dst_ip);
            std::mem::swap(&mut f.src_port, &mut f.dst_port);
            r
        };
        let guess = Report {
            sure: false,
            ..report(9)
        };
        let mut k = Known::new(10);
        assert!(news(&mut k, &guess) && !news(&mut k, &guess));
        assert_eq!(k.verdict(&guess), Verdict::Unknown);
        assert!(news(&mut k, &turned(guess)));
        k.note(&report(9));
        assert_eq!(k.verdict(&guess), Verdict::Began);
        assert_eq!(k.verdict(&turned(guess)), Verdict::Answered);
        // The one who sent first began, if the same source says so.
        let mut k = Known::new(10);
        let later = |source| Report {
            begin: 5,
            source,
            ..turned(guess)
        };
        k.note(&guess);
        k.note(&later(Source::Suricata));
        assert_eq!(k.verdict(&guess), Verdict::Unknown);
        k.note(&later(Source::Zeek));
        assert_eq!(k.verdict(&guess), Verdict::Began);
        assert_eq!(k.verdict(&later(Source::Zeek)), Verdict::Answered);
    }
}
