//! Which devices are on the network: one record for each, kept over restarts.
//! What is new about them is reported, log only (`tell.rs`).
//!
//! **Identity.** The hardware address is the key. Everything else is evidence
//! beside it: names, addresses with the time they were held, DHCP habits,
//! VLANs, services, destinations. Two records are never merged; the list only
//! suggests that they may be one device ([`suggestions`]).
//!
//! **Behind a router** every sender has the router's hardware address. So an
//! address in a packet proves little about the device whose hardware address
//! is beside it. An address is *given* when a DHCP server or the gateway's own
//! report ties it to the device, and only *seen* when it was merely beside it
//! in traffic. A device that is seen with an address that cannot be its own
//! *passes on* the traffic of others. From then on only given addresses, and
//! what was learned through them, count as its own; what had been seen is kept
//! apart as "behind it". Nothing is thrown away for that, because anybody on
//! the same network can forge a packet that makes a device look like a router.
//!
//! An address that more than one device may be using is *disputed*: it counts for
//! none of them. One function decides whose an address is, and it accepts no
//! excuse that a forged packet could make, such as a release.
//!
//! **Guests** are counted, not described. While there are guest networks, only
//! an address or a VLAN that is certainly not a guest's makes a record or adds
//! to one. Every event passes that one gate first.
//!
//! **Once.** Every line of an input has a number that stays the same when it is
//! read again. Each device remembers the last one it has counted and is saved
//! in one step with it, in a file of its own.
//!
//! **Room.** The number of devices and all that is kept of one are fixed. A new
//! device never takes the place of one that is confirmed, or that has been
//! known for two weeks or more, unless that has been gone for months. What
//! finds no room is counted.
//!
//! **Text** that devices choose is shortened and cleaned
//! ([`tw_event::clean`]), and only ever shown as what they call themselves.

#![forbid(unsafe_code)]

mod book;
mod device;
mod guests;
mod list;
mod news;
mod platform;
mod register;
mod tell;
mod view;

pub use book::{Book, Done, Order, Request, carry_out};
pub use device::{Address, Device, Dhcp, How, Name, NamedBy, Offer, Talk, To};
pub use guests::{Guests, Who};
pub use list::{Suggestion, list, read, suggestions};
pub use platform::{open_lock, open_plain};
pub use register::{Change, Register, User, What, time_of};
pub use tell::Handed;
pub use view::{Snapshot, View};

use ipnet::IpNet;
use serde::Deserialize;
use std::net::IpAddr;
use tw_event::Mac;

pub(crate) const SECOND: i64 = 1_000_000;
pub(crate) const DAY: i64 = 86_400 * SECOND;

/// The settings, `[devices]` in the engine's configuration.
#[derive(Clone, Debug, PartialEq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Settings {
    pub enabled: bool,
    /// Whether what is new is reported. Without it the record is kept all the
    /// same, and nothing is learned for the reports.
    pub reports: bool,
    /// Devices with an address from their maker.
    pub devices: usize,
    /// Devices with an address that was made up, as phones do. They have places
    /// of their own.
    pub made_up: usize,
    /// Devices of the second kind are dropped when they were not seen for this
    /// long, unless they are confirmed.
    pub made_up_days: u32,
    /// A device that has been known for two weeks keeps its place for this long
    /// after it was last seen. One known for less makes way after as long as
    /// it had been around, at least a day. Confirmed ones never do.
    pub forget_days: u32,
    /// A device that comes back after it was not seen for this many days is
    /// reported. 0 is never. One with a made-up address is forgotten after
    /// `made_up_days`, unless it is confirmed, and is then reported as new.
    pub back_days: u32,
    /// Destinations kept of a device: this many names, this many addresses and
    /// this many other devices.
    pub destinations: usize,
    /// How long a destination is kept after the last contact. At most 30.
    pub destination_days: u32,
    /// Hardware addresses of routers. Others are recognised by their traffic.
    pub routers: Vec<Mac>,
    /// Devices that are not to be taken for a router, whatever they send.
    pub not_routers: Vec<Mac>,
    /// A device seen with this many different IPv4 addresses within a day
    /// passes on traffic of others ...
    pub router_addresses: usize,
    /// ... and so does one with addresses in this many IPv6 networks (/64).
    pub router_prefixes: usize,
    /// Networks for guests. Devices there are counted and not described.
    pub guest_networks: Vec<IpNet>,
    /// Their VLANs, in addition to the networks.
    pub guest_vlans: Vec<u16>,
    /// The DHCP servers of this site. If there are any here, what others give is
    /// not believed. The first one seen could be the wrong one, so none is
    /// chosen without this.
    pub dhcp_servers: Vec<IpAddr>,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            enabled: true,
            reports: true,
            devices: 500,
            made_up: 250,
            made_up_days: 7,
            forget_days: 180,
            back_days: 30,
            destinations: 100,
            destination_days: 30,
            routers: vec![],
            not_routers: vec![],
            router_addresses: 8,
            router_prefixes: 4,
            guest_networks: vec![],
            guest_vlans: vec![],
            dhcp_servers: vec![],
        }
    }
}

impl Settings {
    pub fn check(&self) -> Result<(), String> {
        let most = device::ADDRESSES;
        for (name, n, lo, hi) in [
            ("devices", self.devices, 1, 10_000),
            ("made_up", self.made_up, 1, 10_000),
            ("made_up_days", self.made_up_days as usize, 1, 30),
            ("forget_days", self.forget_days as usize, 14, 3660),
            ("back_days", self.back_days as usize, 0, 3660),
            ("destinations", self.destinations, 1, 1000),
            ("destination_days", self.destination_days as usize, 1, 30),
            ("router_addresses", self.router_addresses, 2, most),
            ("router_prefixes", self.router_prefixes, 2, most),
        ] {
            if !(lo..=hi).contains(&n) {
                return Err(format!("{name} must be {lo} to {hi}"));
            }
        }
        // A DHCP exchange does not tell its VLAN, only addresses.
        if self.guest_networks.is_empty() && !self.guest_vlans.is_empty() {
            return Err("guest_vlans needs guest_networks too".into());
        }
        Ok(())
    }

    pub(crate) fn is_guest(&self, a: IpAddr) -> bool {
        self.guest_networks.iter().any(|n| n.contains(&a))
    }
}
