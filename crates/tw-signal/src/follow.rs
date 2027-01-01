//! Who is followed: not guests, and not the networks to ignore.

use crate::day::{Day, Lost, Record};
use crate::key::{Key, Kind};
use crate::quiet::Extra;
use crate::{Settings, Site};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use std::sync::Arc;
use tw_device::{Guests, Who};

/// Different VLANs remembered of a record.
const VLANS: usize = 16;
/// Stands for no VLAN, and for more than there is room for. Neither is one.
const NONE: u16 = 0;
const MORE: u16 = u16::MAX;

/// Kept with each day, to know what was let in then.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub(crate) struct Follow {
    guests: Guests,
    ignore: Vec<IpNet>,
}

impl Follow {
    pub(crate) fn new(set: &Settings, site: &Site) -> Follow {
        Follow {
            guests: site.guests.clone(),
            ignore: set.ignore.clone(),
        }
    }

    /// Whether anybody is left out at all.
    pub(crate) fn any(&self) -> bool {
        self.guests.any() || !self.ignore.is_empty()
    }

    fn ignored(&self, a: IpAddr) -> bool {
        self.ignore.iter().any(|n| n.contains(&a))
    }

    /// Whether this address is certainly to be followed.
    pub(crate) fn home(&self, a: IpAddr, vlan: Option<u16>) -> bool {
        !self.ignored(a) && self.guests.who(Some(a), vlan) == Who::Home
    }

    /// The same for whoever is known by the address alone, from whatever VLAN it came.
    pub(crate) fn surely_home(&self, a: IpAddr) -> bool {
        self.home(a, None) && !self.guests.by_vlan()
    }

    /// Whether this address can be named beside one that is followed.
    pub(crate) fn other(&self, a: IpAddr, vlan: Option<u16>) -> bool {
        !self.ignored(a) && !self.guests.maybe(a, vlan)
    }

    /// Whether whoever `new` leaves out was left out by this one, too.
    pub(crate) fn covers(&self, new: &Follow) -> bool {
        let ignore = |n: &IpNet| self.ignore.iter().any(|o| o.contains(n));
        self.guests.covers(&new.guests) && new.ignore.iter().all(ignore)
    }

    /// Removes from a day what these rules would not have let in. Returns whether
    /// there was anything. Accounts and fingerprints do not tell from which
    /// addresses they came, so they all go.
    pub(crate) fn forget(&self, d: &mut Day) -> bool {
        let old = std::mem::replace(&mut d.follow, self.clone());
        if old.covers(self) {
            return false;
        }
        // Kinds of which somebody went who can be followed again. Then not being
        // there is no proof that nothing happened.
        let mut open: Vec<Kind> = vec![];
        let n = d.records.len();
        let mut moved = false;
        for r in d.records.values_mut().map(Arc::make_mut) {
            if r.addr.is_some_and(|a| !self.home(a.1, None)) {
                r.addr = None;
                moved = true;
            }
        }
        d.records.retain(|k, r| {
            let by = |v: Option<u16>| match k {
                Key::Host(a) => self.home(*a, v),
                Key::Pair(a, b) => self.home(*a, v) && self.other(*b, v),
                Key::Agent(_) | Key::Sensor(_) | Key::Stream(..) => true,
                Key::Account(_)
                | Key::AccountAt(..)
                | Key::Fingerprint(_)
                | Key::FingerprintAt(..) => false,
            };
            let stays = r.vlans.iter().all(|v| match *v {
                NONE => by(None),
                MORE => false,
                v => by(Some(v)),
            });
            let again = match k {
                Key::Host(a) | Key::Pair(a, _) => {
                    !self.ignored(*a) && self.guests.who(Some(*a), None) != Who::Guest
                }
                _ => true,
            };
            if !stays && again && !open.contains(&k.kind()) {
                open.push(k.kind());
            }
            stays
        });
        for k in open {
            let l = d.lost.entry(k).or_default();
            l.best = Lost::ANYBODY;
        }
        d.records.shrink_to_fit();
        d.recount();
        // Whose lookups the names come from is not kept, so if any may be those of a
        // guest, all go.
        let hosts = |a: IpAddr| d.records.contains_key(&Key::Host(a));
        let mixed = |e: &Extra| e.any_but(|a, b| hosts(a) && self.other(b, None));
        if d.records.len() < n || d.extra.as_ref().is_some_and(mixed) {
            moved |= d.extra.take().is_some();
        }
        moved || d.records.len() < n
    }
}

/// Remembers a VLAN of a record. Which ones are kept does not depend on the order.
pub(crate) fn note_vlan(r: &mut Record, vlan: Option<u16>) {
    let v = vlan.unwrap_or(NONE);
    let Err(at) = r.vlans.binary_search(&v) else {
        return;
    };
    r.vlans.insert(at, v);
    if r.vlans.len() > VLANS {
        r.vlans.truncate(VLANS - 1);
        r.vlans.push(MORE);
    }
}
