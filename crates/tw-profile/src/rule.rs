//! One rule, and which connections it is about.

use crate::contact::{Contact, Place, Side};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};

/// What a rule says about the connections it is about.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Says {
    /// The device does not do this.
    Never,
    /// It does this, and sends no more than an amount in one connection.
    Should,
    /// This is part of its job.
    May,
}

/// Where a rule comes from. What was seen elsewhere has no place here: a file that
/// says so is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Origin {
    /// Follows from what the device is for.
    Job,
    /// The maker says so in a public document.
    Maker,
    /// The owner says so.
    Owner,
    /// Was seen on this network.
    SeenHere,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Source {
    pub from: Origin,
    /// The maker's document, and when it was read.
    pub link: Option<String>,
    pub date: Option<String>,
}

/// How far a rule has been tried.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    /// Written down, and tried on generated traffic only.
    Provisional,
    /// Tried on a real network.
    Tried,
}

/// The later ones come on top of the earlier ones.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Layer {
    Kind,
    Maker,
    Model,
    Owner,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum With {
    Inside,
    Outside,
    Anywhere,
}

impl With {
    pub(crate) fn has(self, p: Place) -> bool {
        match self {
            With::Inside => p == Place::Inside,
            With::Outside => p == Place::Outside,
            With::Anywhere => p != Place::Nobody,
        }
    }

    fn meets(self, o: With) -> bool {
        self == o || self == With::Anywhere || o == With::Anywhere
    }
}

/// The findings of other detectors that a rule can be about.
pub(crate) const FINDINGS: [&str; 2] = ["host_sweep", "port_sweep"];

/// Which connections, or which finding, a rule is about.
#[derive(Clone, Debug, PartialEq)]
pub enum When {
    Contact {
        side: Side,
        with: With,
        proto: u8,
        /// Ports of the side that was asked. None at all means any.
        ports: Vec<(u16, u16)>,
        /// Names that were asked for. With some, the rule is held against records
        /// that have names, and otherwise only against those of connections.
        names: Vec<String>,
        /// Addresses of the other side. None at all means any.
        addresses: Vec<IpNet>,
    },
    Finding {
        name: &'static str,
        with: With,
    },
}

/// Whether a name is what a pattern stands for: itself, or with `*.` in front
/// everything below it.
fn named(pattern: &str, name: &str) -> bool {
    match pattern.strip_prefix("*.") {
        Some(p) => name
            .strip_suffix(p)
            .is_some_and(|n| n.len() > 1 && n.ends_with('.')),
        None => pattern == name,
    }
}

fn name_meets(a: &str, b: &str) -> bool {
    let below = |a: &str, b: &str| a == b || b.strip_prefix("*.").is_some_and(|_| named(b, a));
    below(a, b) || below(b, a)
}

fn some<T>(a: &[T], b: &[T], meets: impl Fn(&T, &T) -> bool) -> bool {
    a.is_empty() || b.is_empty() || a.iter().any(|x| b.iter().any(|y| meets(x, y)))
}

impl When {
    /// `name` is one of those in the record, or none if it has none.
    pub(crate) fn is_about(&self, c: &Contact, s: Side, name: Option<&str>) -> bool {
        let When::Contact {
            side,
            with,
            proto,
            ports,
            names,
            addresses,
        } = self
        else {
            return false;
        };
        let port = |p: u16| ports.iter().any(|(a, b)| (*a..=*b).contains(&p));
        *side == s
            && *proto == c.proto
            && with.has(c.place(s))
            && (ports.is_empty() || c.port.is_some_and(port))
            && match name {
                Some(n) => names.iter().any(|p| named(p, n)),
                None => names.is_empty(),
            }
            && (addresses.is_empty() || addresses.iter().any(|n| n.contains(&c.peer(s))))
    }

    /// Whether there can be something that both are about.
    pub(crate) fn meets(&self, o: &When) -> bool {
        match (self, o) {
            (
                When::Contact {
                    side,
                    with,
                    proto,
                    ports,
                    names,
                    addresses,
                },
                When::Contact {
                    side: s,
                    with: w,
                    proto: p,
                    ports: q,
                    names: n,
                    addresses: a,
                },
            ) => {
                side == s
                    && with.meets(*w)
                    && proto == p
                    && some(ports, q, |x, y| x.0 <= y.1 && y.0 <= x.1)
                    && names.is_empty() == n.is_empty()
                    && some(names, n, |x, y| name_meets(x, y))
                    && some(addresses, a, |x, y| x.contains(y) || y.contains(x))
            }
            (When::Finding { name, with }, When::Finding { name: n, with: w }) => {
                name == n && with.meets(*w)
            }
            _ => false,
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Rule {
    /// Never used again for something else.
    pub name: String,
    pub says: Says,
    pub reason: String,
    pub source: Source,
    pub state: State,
    pub layer: Layer,
    pub when: When,
    /// For [`Says::Should`]: the most that the device sends in one connection.
    pub sent_at_most: Option<u64>,
}

impl Rule {
    /// Whether it can lead to a notice.
    pub(crate) fn forbids(&self) -> bool {
        self.says != Says::May
    }

    pub(crate) fn broken_by(&self, c: &Contact, s: Side, name: Option<&str>) -> bool {
        self.when.is_about(c, s, name)
            && match self.says {
                Says::Never => true,
                Says::Should => c.sent(s).is_some_and(|n| Some(n) > self.sent_at_most),
                Says::May => false,
            }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_and_what_is_below_them() {
        assert!(named("*.a.example", "x.a.example") && named("*.a.example", "y.x.a.example"));
        for not in ["a.example", ".a.example", "xa.example", "a.example.com"] {
            assert!(!named("*.a.example", not), "{not}");
        }
        assert!(
            name_meets("*.a.example", "*.b.a.example") && name_meets("x.a.example", "*.a.example")
        );
        assert!(!name_meets("*.a.example", "*.b.example"));
    }
}
