//! Which connections have been looked at. Zeek, Suricata and the gateway all
//! report the same ones, at different times and not always from the same side.
//! Community ID is the same for all of them and for both directions.

use std::collections::HashMap;
use tw_event::Flow;
use tw_key::community_id;

/// Clocks of the tools differ a little, and so do their ideas of when a
/// connection began.
const SLACK: i64 = 5_000_000;

#[derive(Clone, Copy)]
struct Seen {
    begin: i64,
    end: i64,
    /// Whether the lower end (address, port) was taken to have begun it.
    lower_began: bool,
    /// Whether that was seen, and not guessed.
    sure: bool,
}

/// The connections reported last. Bounded: the older half is forgotten when
/// the newer is full. A forgotten connection may be looked at once more, and
/// then the windows, which count different values, still count it once.
pub struct Known {
    new: HashMap<String, Seen>,
    old: HashMap<String, Seen>,
    half: usize,
}

impl Known {
    pub fn new(max: usize) -> Known {
        Known {
            new: HashMap::new(),
            old: HashMap::new(),
            half: (max / 2).max(1),
        }
    }

    /// Whether this report tells of a connection not seen before, or corrects
    /// a guess about who began it.
    pub fn is_news(&mut self, f: &Flow, begin: i64, end: i64, sure: bool) -> bool {
        // Without ports there is nothing to tell connections apart by.
        let Ok(id) = community_id(f) else { return true };
        let now = Seen {
            begin,
            end: end.max(begin),
            lower_began: (f.src_ip, f.src_port) < (f.dst_ip, f.dst_port),
            sure,
        };
        let before = self.new.get(&id).or_else(|| self.old.get(&id)).copied();
        let same = before.filter(|b| {
            now.begin <= b.end.saturating_add(SLACK) && b.begin <= now.end.saturating_add(SLACK)
        });
        let (keep, news) = match same {
            None => (now, true),
            Some(b) => {
                let corrects = now.sure && !b.sure;
                let all = Seen {
                    begin: b.begin.min(now.begin),
                    end: b.end.max(now.end),
                    ..if corrects { now } else { b }
                };
                (all, corrects && now.lower_began != b.lower_began)
            }
        };
        if self.new.len() >= self.half && !self.new.contains_key(&id) {
            self.old = std::mem::take(&mut self.new);
        }
        self.new.insert(id, keep);
        news
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn memory_is_bounded() {
        let mut k = Known::new(10);
        let f = |port| Flow {
            src_ip: "10.0.0.1".parse().unwrap(),
            dst_ip: "10.0.0.2".parse().unwrap(),
            proto: 6,
            src_port: Some(port),
            dst_port: Some(80),
            icmp: None,
        };
        for p in 0..1000 {
            assert!(k.is_news(&f(p), 0, 0, true));
            assert!(!k.is_news(&f(p), 0, 0, true));
            assert!(k.new.len() + k.old.len() <= 10);
        }
        // The last few are remembered, the first are not.
        assert!(!k.is_news(&f(996), 0, 0, true));
        assert!(k.is_news(&f(0), 0, 0, true));
    }
}
