//! Who is a guest. The record of devices and whatever else follows somebody ask
//! here, so that guests are named once and treated alike.

use crate::Settings;
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;

/// Whether something may be written down.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Who {
    /// It is certainly no guest.
    Home,
    Guest,
    /// Nothing tells. Then it is treated like a guest.
    Unsure,
}

/// What tells guests from others: `guest_networks`, `guest_vlans` and the
/// networks that count as inside. It does not matter whether the record of
/// devices is switched on.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Guests {
    networks: Vec<IpNet>,
    vlans: Vec<u16>,
    internal: Vec<IpNet>,
}

/// Whether it only counts between neighbours. Everybody can make one up.
pub(crate) fn link_local(a: IpAddr) -> bool {
    match a {
        IpAddr::V4(x) => x.is_link_local(),
        IpAddr::V6(x) => x.is_unicast_link_local(),
    }
}

/// Whether it is the address of nobody in particular.
pub(crate) fn nobody(a: IpAddr) -> bool {
    a.is_unspecified()
        || a.is_multicast()
        || a.is_loopback()
        || matches!(a, IpAddr::V4(x) if x.is_broadcast())
}

impl Guests {
    pub fn new(set: &Settings, internal: &[IpNet]) -> Guests {
        Guests {
            networks: set.guest_networks.clone(),
            vlans: set.guest_vlans.clone(),
            internal: internal.to_vec(),
        }
    }

    /// Whether there can be any here.
    pub fn any(&self) -> bool {
        !self.networks.is_empty()
    }

    /// Whether some are told by their VLAN. Then an address alone does not say that somebody
    /// is at home.
    pub fn by_vlan(&self) -> bool {
        self.any() && !self.vlans.is_empty()
    }

    pub fn inside(&self, a: IpAddr) -> bool {
        self.internal.iter().any(|n| n.contains(&a))
    }

    /// Who has this address in this VLAN. This is the only place that decides
    /// it. While nobody here can be a guest, everybody is at home.
    pub fn who(&self, a: Option<IpAddr>, vlan: Option<u16>) -> Who {
        if !self.any() {
            return Who::Home;
        }
        if a.is_some_and(|a| self.networks.iter().any(|n| n.contains(&a))) {
            return Who::Guest;
        }
        if let Some(v) = vlan.filter(|_| !self.vlans.is_empty()) {
            return if self.vlans.contains(&v) {
                Who::Guest
            } else {
                Who::Home
            };
        }
        // Guests have IPv6 too. As long as no such network of theirs is known,
        // no IPv6 address tells anything.
        let v6 = || self.networks.iter().any(|n| n.addr().is_ipv6());
        let told =
            |a: IpAddr| !nobody(a) && !link_local(a) && self.inside(a) && (a.is_ipv4() || v6());
        if a.is_some_and(told) {
            Who::Home
        } else {
            Who::Unsure
        }
    }

    /// Whether everybody whom `new` calls a guest, or is not sure of, was treated
    /// so by this one, too.
    pub fn covers(&self, new: &Guests) -> bool {
        let v6 = |g: &Guests| g.networks.iter().any(|n| n.addr().is_ipv6());
        !new.any()
            || self.internal == new.internal
                && v6(self) == v6(new)
                && self.vlans.is_empty() == new.vlans.is_empty()
                && new.vlans.iter().all(|v| self.vlans.contains(v))
                && (new.networks.iter()).all(|n| self.networks.iter().any(|o| o.contains(n)))
    }

    /// Whether the other end of a connection can be a guest's. One outside is
    /// not.
    pub fn maybe(&self, a: IpAddr, vlan: Option<u16>) -> bool {
        match self.who(Some(a), vlan) {
            Who::Home => false,
            Who::Guest => true,
            Who::Unsure => link_local(a) || self.inside(a),
        }
    }
}
