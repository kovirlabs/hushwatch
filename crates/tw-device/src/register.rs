//! What an event says about which device, and the limits on the whole.

use crate::device::{Address, Device, How, LONG, NamedBy, Passing, To, Whose, day_of, whose};
use crate::guests::{self, Who, link_local, nobody};
use crate::news::{self, Basis, Case, Ear, Group};
use crate::tell::{self, Kind};
use crate::view::Snapshot;
use crate::{DAY, SECOND, Settings};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha1::{Digest, Sha1};
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::hash::{BuildHasher, RandomState};
use std::net::IpAddr;
use std::time::{Duration, Instant};
use tw_event::{Dhcp, Event, Mac, Source, clean, proto};

/// An event dated further ahead than this, or further back than [`BACK`], is
/// taken to be from now.
const AHEAD: i64 = 300 * SECOND;
const BACK: i64 = 7 * DAY;
/// If the reader has not come round for this long, no time goes by for what is
/// not seen.
const STUCK: Duration = Duration::from_secs(30);
/// How often old things are looked for.
const SWEEP: i64 = 3600 * SECOND;
/// Longest lease that is believed.
const LEASE: u64 = 30 * 86_400;
/// Guests told apart in one day, and days for which their number is kept.
const GUESTS: usize = 4096;
const GUEST_DAYS: usize = 30;
/// Changes by the owner that are remembered.
const CHANGES: usize = 500;

/// What the owner did.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum What {
    Confirmed,
    /// And confirmed with it.
    Named,
    /// It does one thing only.
    Single,
    /// It does not, or no longer.
    Several,
    /// What kind of device it is, or that this is not said any more.
    Kind,
    Deleted,
    /// It was to be deleted, but there was no such device, or no longer.
    Missing,
}

/// A change to the record that somebody asked for.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Change {
    pub at: i64,
    /// The user of the page, or the command line.
    pub by: String,
    pub what: What,
    /// Not known any more once the device is deleted: everything about it goes,
    /// and that includes this.
    pub mac: Option<Mac>,
    /// With [`What::Kind`], which one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    /// Which order it was, so that none is carried out twice.
    pub(crate) id: String,
}

/// The guests of one day. Their addresses are not kept, only hashes with a
/// number that is made up anew each day, to count each once.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct Guests {
    day: i32,
    salt: u64,
    seen: BTreeSet<u64>,
    /// Events of guests beyond the limit.
    more: u64,
    /// The number on earlier days.
    days: Vec<(i32, usize)>,
}

fn hash(salt: u64, m: Mac) -> u64 {
    let h = Sha1::digest([&salt.to_be_bytes()[..], &m.0[..]].concat());
    h.iter().take(8).fold(0, |n, b| n << 8 | u64::from(*b))
}

/// What belongs to no single device, as in its file.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub(crate) struct General {
    pub(crate) watched: i64,
    /// The last line looked at of each input.
    lines: BTreeMap<String, u64>,
    /// Up to these lines, no new record is made: a device was deleted, and must
    /// not come back when old lines are read again.
    floor: BTreeMap<String, u64>,
    guests: Guests,
    /// Events of devices for which there was no place: [known maker, made up].
    without_room: [u64; 2],
    /// Events without an address or VLAN that tells whether it is a guest.
    unplaced: u64,
    /// Addresses given by a DHCP server that is not in the settings.
    other_servers: u64,
    /// Events from an address that more than one device may be using.
    in_dispute: u64,
    dropped: u64,
    /// How long each input has been heard, for each [`Kind`] of line.
    pub(crate) ears: BTreeMap<String, [Ear; 3]>,
    /// Reports that there was no place for a device.
    pub(crate) full: Vec<Case>,
    /// Oldest first.
    changes: VecDeque<Change>,
    /// The same for [`What::Kind`]. Apart, because a version that does not know that word
    /// would not understand the file, and forget the rest of it.
    kinds: VecDeque<Change>,
}

impl General {
    /// All changes, oldest first.
    fn changes(&self) -> Vec<Change> {
        let mut all: Vec<Change> = self.changes.iter().chain(&self.kinds).cloned().collect();
        all.sort_by_key(|c| c.at);
        all.drain(..all.len().saturating_sub(CHANGES));
        all
    }
}

/// Something with a file, and since when that is behind.
pub(crate) struct Kept<T> {
    pub(crate) it: T,
    pub(crate) unsaved: Option<Instant>,
    /// The same for what is being written now.
    pub(crate) writing: Option<Instant>,
}

impl<T> Kept<T> {
    pub(crate) fn new(it: T) -> Kept<T> {
        Kept {
            it,
            unsaved: None,
            writing: None,
        }
    }

    pub(crate) fn touch(&mut self, now: Instant) {
        self.unsaved.get_or_insert(now);
    }

    pub(crate) fn unsaved_since(&self, t: Instant) -> bool {
        [self.unsaved, self.writing]
            .iter()
            .flatten()
            .any(|u| *u <= t)
    }
}

/// The devices. [`crate::Book`] keeps it on disk.
pub struct Register {
    pub(crate) set: Settings,
    /// Tells guests from others.
    gate: guests::Guests,
    pub(crate) watched: i64,
    ticked: Instant,
    /// The time by this machine's clock when it was last told.
    pub(crate) wall: i64,
    swept: Option<i64>,
    pub(crate) devices: HashMap<Mac, Kept<Device>>,
    /// Who has or had an address.
    pub(crate) by_addr: HashMap<IpAddr, Vec<Mac>>,
    /// Those that had more IPv4 addresses than are kept.
    more_addrs: BTreeSet<Mac>,
    pub(crate) general: Kept<General>,
    /// No device makes way before this (watched), for each kind.
    full_until: [i64; 2],
    /// Devices whose files are to be removed.
    pub(crate) remove: BTreeSet<Mac>,
    /// Something was deleted or changed by the owner, and that is not on the disk.
    pub(crate) unsettled: bool,
    /// Counts what the owner did.
    pub(crate) version: u64,
    /// Save everything that is unsaved since this moment.
    pub(crate) hurry: Option<Instant>,
    /// When reports about several devices were stored.
    pub(crate) handed: BTreeMap<(Group, i64), Instant>,
    seen_before: u64,
    odd_time: u64,
    pub(crate) unreadable_files: u64,
    pub(crate) save_errors: u64,
}

/// One line on its way through the register.
pub(crate) struct Pass<'a> {
    pub(crate) input: &'a str,
    line: u64,
    pub(crate) event: &'a Event,
    /// When it began and was last seen.
    pub(crate) t: i64,
    pub(crate) end: i64,
    pub(crate) now: Instant,
    /// Whether the line is new for the devices it was about so far.
    pub(crate) fresh: Vec<(Mac, bool)>,
    /// What it proves.
    pub(crate) basis: Basis,
    /// What it can tell of, and whether its input has been heard about that for long
    /// enough to say what is new.
    pub(crate) kind: Kind,
    pub(crate) open: bool,
}

impl Pass<'_> {
    /// Whether the line has the hardware address of the device, and not only an IP
    /// address that it had.
    pub(crate) fn shows(&self, m: Mac) -> bool {
        let link = self.event.link.unwrap_or_default();
        [link.src_mac, link.dst_mac].contains(&Some(m))
    }
}

/// One end of a connection.
#[derive(Clone, Copy)]
pub(crate) struct End {
    pub(crate) addr: IpAddr,
    pub(crate) mac: Option<Mac>,
    /// It has sent something, so it exists.
    pub(crate) spoke: bool,
}

/// A connection with the side first that asked, and what is known of it.
pub(crate) struct Contact {
    pub(crate) ends: [End; 2],
    pub(crate) proto: u8,
    pub(crate) port: Option<u16>,
    vlan: Option<u16>,
    /// The first side asked and the other one answered.
    answered: bool,
    /// The other side offers a service there.
    pub(crate) service: bool,
    basis: Basis,
}

/// Reads who asked whom from the records of whole connections. Only what the
/// tools saw counts, not the ports: a scan can come from any port.
fn contact(e: &Event) -> Option<Contact> {
    let f = e.flow?;
    let r = &e.raw;
    let sent = |v: &Value| v.as_u64().map(|n| n > 0);
    let flags = |v: &Value| u8::from_str_radix(v.as_str().unwrap_or(""), 16).unwrap_or(0);
    let tcp = f.proto == proto::TCP;
    let (spoke, answered, service) = match (e.source, e.kind.as_str()) {
        (Source::Zeek, "conn") => {
            let h = r["history"].as_str().unwrap_or("");
            // Capital letters are the first side's: S its opening packet, D
            // data; h and d are the other's answer. ^ means that Zeek has
            // turned it around because of the ports.
            let ok = if tcp {
                h.contains('S') && h.contains('h')
            } else {
                !h.contains('^') && h.contains('D') && h.contains('d')
            };
            let spoke = [
                sent(&r["orig_pkts"]).unwrap_or(true),
                sent(&r["resp_pkts"]).unwrap_or(false),
            ];
            (spoke, ok, ok)
        }
        (Source::Suricata, "flow") => {
            let n = |k: &str| sent(&r["flow"][k]).unwrap_or(false);
            let spoke = [n("pkts_toserver"), n("pkts_toclient")];
            let (a, b) = (
                flags(&r["tcp"]["tcp_flags_ts"]),
                flags(&r["tcp"]["tcp_flags_tc"]),
            );
            let ok = if tcp {
                a & 0x02 != 0 && b & 0x12 == 0x12
            } else {
                spoke == [true; 2]
            };
            (spoke, ok, ok)
        }
        // One direction only, and no hardware addresses. A client that goes
        // on after its opening packet was answered. The other way round has
        // the same flags, so here the ports have to tell which is which.
        (Source::Flowlanes, _) => {
            let bits = r["fields"]["tcpControlBits"].as_u64().unwrap_or(0);
            let asks =
                matches!((f.src_port, f.dst_port), (Some(a), Some(b)) if a >= 32768 && b < 32768);
            ([true, false], tcp && bits & 0x12 == 0x12 && asks, false)
        }
        _ => return None,
    };
    let ports = f.proto != proto::ICMP && f.proto != proto::ICMP6;
    let link = e.link.unwrap_or_default();
    Some(Contact {
        ends: [
            End {
                addr: folded(f.src_ip),
                mac: link.src_mac.filter(|m| real(*m)),
                spoke: spoke[0],
            },
            End {
                addr: folded(f.dst_ip),
                mac: link.dst_mac.filter(|m| real(*m)),
                spoke: spoke[1],
            },
        ],
        proto: f.proto,
        port: f.dst_port,
        vlan: link.vlan,
        answered: answered && ports,
        service: service && ports,
        basis: match (answered && ports, tcp && e.source != Source::Flowlanes) {
            (true, true) => Basis::Connection,
            // Flow records show one direction only.
            (true, false) if e.source != Source::Flowlanes => Basis::Answered,
            _ => Basis::Packet,
        },
    })
}

/// An IPv4 address, also when it is written as an IPv6 one.
fn folded(a: IpAddr) -> IpAddr {
    a.to_canonical()
}

/// Whether it can be the hardware address of one device.
fn real(m: Mac) -> bool {
    !m.is_group() && m.0 != [0; 6]
}

/// When an event began and ended, as far as that is believed.
fn believed(e: &Event, wall: i64) -> (Option<i64>, Option<i64>) {
    let believe = |t: &i64| (wall - BACK..=wall + AHEAD).contains(t);
    // A long connection may have begun before what is believed.
    (e.ts_micros.filter(believe), e.end_micros.filter(believe))
}

/// When an event was, to ask [`Register::user_of`]. One with a time that cannot be is
/// taken to be from now.
pub fn time_of(e: &Event, wall: i64) -> i64 {
    let (told, end) = believed(e, wall);
    told.or(end).unwrap_or(wall).min(wall)
}

/// Whose doing something is that came from an address, or went to it.
#[derive(Clone, Copy, Debug)]
pub enum User<'a> {
    /// The device was given the address, nobody else is using it, and the device does not
    /// pass on the traffic of others.
    Sure(&'a Device),
    /// It was only seen with the address.
    Seen(&'a Device),
    /// It passes on the traffic of others.
    PassesOn(&'a Device),
    /// More than one may be using it.
    Disputed,
    /// A guest's, or nobody can tell whether it is.
    Guest,
    Unknown,
}

impl Register {
    pub fn new(set: Settings, internal: Vec<IpNet>, now: Instant) -> Register {
        Register {
            gate: guests::Guests::new(&set, &internal),
            set,
            watched: 0,
            ticked: now,
            wall: 0,
            swept: None,
            devices: HashMap::new(),
            by_addr: HashMap::new(),
            more_addrs: BTreeSet::new(),
            general: Kept::new(General::default()),
            full_until: [0; 2],
            remove: BTreeSet::new(),
            unsettled: false,
            version: 0,
            hurry: None,
            handed: BTreeMap::new(),
            seen_before: 0,
            odd_time: 0,
            unreadable_files: 0,
            save_errors: 0,
        }
    }

    /// Takes in what the files hold. If the settings leave fewer places now, the
    /// confirmed keep theirs, then those known for long, then those seen last.
    pub(crate) fn load(&mut self, general: General, mut all: Vec<Device>) {
        self.watched = general.watched;
        self.general = Kept::new(general);
        let g = &mut self.general.it;
        if !self.set.reports {
            (g.ears, g.full) = Default::default();
        }
        g.full.iter_mut().for_each(|c| c.state.in_file());
        all.sort_by_key(|d| {
            let long = d.watched_last - d.watched_first >= LONG;
            (d.confirmed.is_none(), !long, -d.watched_last, d.mac)
        });
        for d in &all {
            self.watched = self.watched.max(d.watched);
        }
        for mut d in all {
            d.news.in_file();
            // Reports begin with learning, also for devices known before.
            let begins = self.set.reports && d.news.since.is_none();
            if begins || !self.set.reports {
                d.news = news::News::default();
                d.news.since = begins.then_some(self.watched);
            }
            let made_up = d.mac.is_local();
            if d.confirmed.is_none() && self.count(made_up) >= self.places(made_up) {
                self.general.it.dropped += 1;
                self.remove.insert(d.mac);
                continue;
            }
            for a in &d.addresses {
                index(&mut self.by_addr, a.addr, d.mac);
            }
            if d.others_until.is_some() {
                self.more_addrs.insert(d.mac);
            }
            let mut k = Kept::new(d);
            if begins {
                k.touch(self.ticked);
            }
            self.devices.insert(k.it.mac, k);
        }
        self.forget_guests();
    }

    /// Who has this address in this VLAN; see [`guests::Guests::who`].
    fn who(&self, a: Option<IpAddr>, vlan: Option<u16>) -> Who {
        self.gate.who(a, vlan)
    }

    /// The gate: whether anything of what `m` shows may be written down. If
    /// not, it is counted.
    fn admit(&mut self, p: &mut Pass, new_line: bool, m: Mac, who: Who) -> bool {
        match who {
            Who::Home => return true,
            Who::Guest => self.guest(p, new_line, m),
            Who::Unsure if new_line => {
                self.general.it.unplaced += 1;
                self.general.touch(p.now);
            }
            Who::Unsure => {}
        }
        false
    }

    pub(crate) fn inside(&self, a: IpAddr) -> bool {
        self.gate.inside(a)
    }

    fn maybe_guest(&self, a: IpAddr, vlan: Option<u16>) -> bool {
        self.gate.maybe(a, vlan)
    }

    /// Forgets what was written down about guests before the settings said
    /// which networks are theirs: every device that nothing shows to be at
    /// home, unless it is confirmed or a router by the settings, and of the
    /// others all that may be from a visit there.
    fn forget_guests(&mut self) {
        if self.set.guest_networks.is_empty() {
            return;
        }
        let now = self.ticked;
        let home = |a: &Address| self.who(Some(a.addr), None) == Who::Home;
        let gone = self.devices().filter(|d| {
            let stays = d.confirmed.is_some() || self.set.routers.contains(&d.mac);
            let vlan = |v: &(u16, i64)| self.who(None, Some(v.0)) == Who::Home;
            let home = d.addresses.iter().any(home) || d.vlans.iter().any(vlan);
            !stays && !home
        });
        let gone: BTreeSet<Mac> = gone.map(|d| d.mac).collect();
        for m in &gone {
            self.drop_device(*m, now);
        }
        let all: Vec<Mac> = self.devices.keys().copied().collect();
        for m in all {
            let Some(old) = self.get(m) else { continue };
            // On a VLAN that is known, any address was let in.
            let visited = self.set.guest_vlans.is_empty()
                || old
                    .vlans
                    .iter()
                    .any(|v| self.set.guest_vlans.contains(&v.0))
                || old.addresses.iter().any(|a| self.set.is_guest(a.addr));
            let at_home = |a: IpAddr| {
                !self.set.is_guest(a) && !visited || self.who(Some(a), None) == Who::Home
            };
            let mut d = old.clone();
            d.addresses.retain(|a| at_home(a.addr));
            d.vlans.retain(|v| !self.set.guest_vlans.contains(&v.0));
            d.talks.retain(|x| match &x.to {
                To::Address(a) => at_home(*a) || !self.maybe_guest(*a, None),
                To::Device(m) => !gone.contains(m),
                To::Name(_) => true,
            });
            if let Some(h) = &mut d.dhcp {
                h.requested = h.requested.filter(|a| at_home(*a));
                h.server = h.server.filter(|a| at_home(*a));
            }
            d.news.forget(|m| gone.contains(&m), |a| !at_home(a));
            if d == *old {
                continue;
            }
            let mut lost: Vec<IpAddr> = old.addresses.iter().map(|a| a.addr).collect();
            lost.retain(|a| !d.addresses.iter().any(|x| x.addr == *a));
            for a in lost {
                unindex(&mut self.by_addr, a, m);
            }
            if let Some(k) = self.devices.get_mut(&m) {
                k.it = d;
                k.touch(now);
            }
        }
    }

    pub fn devices(&self) -> impl Iterator<Item = &Device> {
        self.devices.values().map(|d| &d.it)
    }

    pub fn get(&self, mac: Mac) -> Option<&Device> {
        self.devices.get(&mac).map(|d| &d.it)
    }

    /// Whether a device seems to pass on the traffic of others.
    pub fn passes_on(&self, mac: Mac) -> bool {
        self.get(mac)
            .is_some_and(|d| d.passes_on(&self.set, self.watched))
    }

    fn places(&self, made_up: bool) -> usize {
        if made_up {
            self.set.made_up
        } else {
            self.set.devices
        }
    }

    fn count(&self, made_up: bool) -> usize {
        let same = |m: &&Mac| m.is_local() == made_up;
        self.devices.keys().filter(same).count()
    }

    /// Lets the engine's own clock run on, and drops what is too old. `round`
    /// is when the reader last began to go through all inputs: while it is
    /// stuck, a device that is not seen may well be there.
    pub fn tick(&mut self, round: Instant, wall: i64, now: Instant) {
        self.wall = wall;
        if now.saturating_duration_since(round) <= STUCK {
            let gone = now.saturating_duration_since(self.ticked).as_micros();
            let gone = i64::try_from(gone).unwrap_or(0);
            self.watched = self.watched.saturating_add(gone);
        }
        self.ticked = now;
        self.settle(now);
        if self.swept.is_some_and(|t| self.watched - t < SWEEP) {
            return;
        }
        self.swept = Some(self.watched);
        let old = self.watched - i64::from(self.set.made_up_days) * DAY;
        let gone = |d: &Device| d.mac.is_local() && d.confirmed.is_none() && d.watched_last < old;
        let gone: Vec<Mac> = self.devices().filter(|d| gone(d)).map(|d| d.mac).collect();
        for m in gone {
            self.drop_device(m, now);
        }
        // By the calendar, also when the engine was off: it is a promise about
        // how long habits are kept.
        let first = day_of(wall) - self.set.destination_days as i32;
        let oldest = i64::from(first) * DAY;
        for d in self.devices.values_mut() {
            if d.it.drop_talks(first) | d.it.news.prune(wall, oldest) {
                d.touch(now);
            }
        }
        let n = self.general.it.full.len();
        let over = |c: &Case| !c.state.open() && wall - c.start > 2 * DAY || c.start < oldest;
        self.general.it.full.retain(|c| !over(c));
        if n != self.general.it.full.len() {
            self.general.touch(now);
        }
        if self.general.it.guests.day != 0 {
            self.new_day(day_of(wall), now);
        }
    }

    fn drop_device(&mut self, m: Mac, now: Instant) {
        let Some(d) = self.devices.remove(&m) else {
            return;
        };
        for a in d.it.addresses {
            unindex(&mut self.by_addr, a.addr, m);
        }
        self.more_addrs.remove(&m);
        self.remove.insert(m);
        self.full_until[usize::from(m.is_local())] = 0;
        self.general.it.dropped += 1;
        self.general.touch(now);
    }

    /// Confirms a device, and gives it a name if there is one.
    pub fn confirm(
        &mut self,
        mac: Mac,
        name: Option<&str>,
        wall: i64,
        now: Instant,
    ) -> Result<String, String> {
        let d = self.devices.get_mut(&mac).ok_or("no such device")?;
        d.it.confirmed.get_or_insert(wall);
        if let Some(n) = name {
            let n = clean(n.trim(), crate::device::NAME);
            d.it.label = (!n.is_empty()).then_some(n);
        }
        d.touch(now);
        Ok(match &d.it.label {
            Some(l) => format!("{mac} is confirmed as {l}"),
            None => format!("{mac} is confirmed"),
        })
    }

    /// Notes whether a device does one thing only.
    pub fn single(&mut self, mac: Mac, yes: bool, now: Instant) -> Result<String, String> {
        let d = self.devices.get_mut(&mac).ok_or("no such device")?;
        d.it.single = yes;
        d.touch(now);
        Ok(if yes {
            format!("{mac} has a single purpose: names it never asked for before are reported")
        } else {
            format!("{mac} has no single purpose: names it asks for are not reported")
        })
    }

    /// Notes what kind of device it is, by a name in [`tw_profile::kinds`], or that this is
    /// not known.
    pub fn kind(&mut self, mac: Mac, kind: Option<&str>, now: Instant) -> Result<String, String> {
        let known = |k: &str| {
            tw_profile::kind(k).ok_or_else(|| {
                let all: Vec<_> = tw_profile::kinds().iter().map(|k| &*k.name).collect();
                format!(
                    "there is no kind {:?}; there are: {}",
                    clean(k, crate::device::NAME),
                    all.join(", ")
                )
            })
        };
        let kind = kind.map(known).transpose()?;
        let d = self.devices.get_mut(&mac).ok_or("no such device")?;
        d.it.kind = kind.map(|k| k.name.clone());
        d.touch(now);
        Ok(match kind {
            Some(k) => format!("{mac} is of the kind {}", k.name),
            None => format!("{mac} is of no kind"),
        })
    }

    /// Deletes a device and everything about it, also where it is a destination
    /// of others.
    pub fn delete(&mut self, mac: Mac, now: Instant) -> Result<String, String> {
        if !self.devices.contains_key(&mac) {
            // A damaged file of it may be there all the same.
            self.remove.insert(mac);
            return Err("no such device".into());
        }
        self.drop_device(mac, now);
        for d in self.devices.values_mut() {
            let n = d.it.talks.len();
            d.it.talks.retain(|x| x.to != To::Device(mac));
            let told = d.it.news.forget(|m| m == mac, |_| false);
            if told || n != d.it.talks.len() {
                d.touch(now);
            }
        }
        let g = &mut self.general.it;
        g.floor = g.lines.clone();
        Ok(format!(
            "{mac} is deleted. If it is still on the network, it will be listed again as new"
        ))
    }

    /// Whether this order was carried out before.
    pub(crate) fn did(&self, id: &str) -> bool {
        let g = &self.general.it;
        g.changes.iter().chain(&g.kinds).any(|c| c.id == id)
    }

    /// Remembers who changed what. After a device is deleted nothing here says
    /// which one it was.
    pub(crate) fn note(&mut self, c: Change, now: Instant) {
        let g = &mut self.general.it;
        let mut c = c;
        if matches!(c.what, What::Deleted | What::Missing) {
            let gone = c.mac.take();
            let all = g.changes.iter_mut().chain(&mut g.kinds);
            for x in all.filter(|x| x.mac == gone) {
                (x.mac, x.kind) = (None, None);
            }
        }
        let all = match c.what {
            What::Kind => &mut g.kinds,
            _ => &mut g.changes,
        };
        all.push_back(c);
        while all.len() > CHANGES {
            all.pop_front();
        }
        self.version += 1;
        self.general.touch(now);
    }

    /// A copy of everything, so that nobody has to wait while it is written out.
    pub(crate) fn snapshot(&self) -> Snapshot {
        let mut devices: Vec<Device> = self.devices().cloned().collect();
        devices.sort_by_key(|d| (d.mac.is_local(), d.confirmed.is_some(), -d.first, d.mac));
        Snapshot {
            version: self.version,
            devices,
            watched: self.watched,
            set: self.set.clone(),
            status: self.status(),
            changes: self.general.it.changes(),
        }
    }

    /// The highest number of a line of this input that anything here remembers.
    pub fn last_line(&self, input: &str) -> u64 {
        let g = &self.general.it;
        let all = self.devices().map(|d| &d.lines);
        all.chain([&g.lines, &g.floor])
            .filter_map(|l| l.get(input))
            .max()
            .map_or(0, |l| *l)
    }

    /// Takes in one event: line number `line` of `input`. `wall` is the time by
    /// this machine's clock, and `now` must not be later than this call.
    pub fn see(&mut self, (input, line): (&str, u64), e: &Event, wall: i64, now: Instant) {
        self.wall = wall;
        let (told, end) = believed(e, wall);
        self.odd_time += u64::from(told.or(end).is_none());
        let t = told.or(end).unwrap_or(wall).min(wall);
        let mut p = Pass {
            input,
            line,
            event: e,
            t,
            end: end.unwrap_or(t).min(wall).max(t),
            now,
            fresh: vec![],
            basis: Basis::Told,
            kind: Kind::Contact,
            open: false,
        };
        let new_line = match self.general.it.lines.get_mut(input) {
            Some(l) if line <= *l => false,
            Some(l) => {
                *l = line;
                true
            }
            None => {
                self.general.it.lines.insert(input.into(), line);
                true
            }
        };
        if let Some(d) = &e.dhcp {
            p.kind = Kind::Lease;
            p.open = self.hear(input, p.kind, p.end, now);
            self.dhcp(&mut p, new_line, d, e.link.and_then(|l| l.vlan));
        } else if let Some(c) = &e.client {
            p.kind = Kind::Lease;
            p.open = self.hear(input, p.kind, p.end, now);
            let who = [(c.host_name.as_deref(), NamedBy::Itself)];
            let names = [who[0], (c.alias.as_deref(), NamedBy::Gateway)];
            let who = self.who(c.addr.map(folded), None);
            if let Some(m) = c.mac.filter(|m| real(*m))
                && self.admit(&mut p, new_line, m, who)
            {
                self.told(&mut p, new_line, m, c.addr, None, &names);
            }
        } else if let Some(c) = contact(e) {
            p.kind = Kind::Contact;
            p.open = self.hear(input, p.kind, p.end, now);
            p.basis = c.basis;
            self.connection(&mut p, new_line, &c);
        } else if matches!(e.kind.as_str(), "dns" | "ssl" | "tls" | "http")
            && matches!(e.source, Source::Zeek | Source::Suricata)
        {
            p.kind = Kind::Name;
            p.open = self.hear(input, p.kind, p.end, now);
            p.basis = tell::basis_of_names(e);
            self.names(&mut p, new_line, e);
        }
        if !p.fresh.is_empty() && p.fresh.iter().all(|f| !f.1) {
            self.seen_before += 1;
        }
    }

    /// The device, if this line is new for it. Makes a record if there is none,
    /// there is room, and `create`.
    pub(crate) fn visit(
        &mut self,
        p: &mut Pass,
        new_line: bool,
        m: Mac,
        create: bool,
    ) -> Option<&mut Device> {
        let new = !self.devices.contains_key(&m);
        if new {
            if !create {
                return None;
            }
            if self
                .general
                .it
                .floor
                .get(p.input)
                .is_some_and(|f| p.line <= *f)
            {
                return None;
            }
            if !self.place(m.is_local(), p.now) {
                if new_line && !p.fresh.iter().any(|f| f.0 == m) {
                    p.fresh.push((m, true));
                    self.general.it.without_room[usize::from(m.is_local())] += 1;
                    if self.set.reports {
                        news::count_full(&mut self.general.it.full, p.t);
                    }
                    self.general.touch(p.now);
                }
                return None;
            }
            // It is back: its old file is overwritten, not removed.
            let mut d = Device::new(m, p.t, self.watched);
            if self.set.reports {
                self.begin(&mut d, p);
            }
            self.devices.insert(m, Kept::new(d));
        }
        let (watched, reports) = (self.watched, self.set.reports);
        let forgotten = i64::from(self.set.destination_days) * DAY;
        let away = i64::from(self.set.back_days) * DAY;
        let d = self.devices.get_mut(&m)?;
        let fresh = match p.fresh.iter().find(|f| f.0 == m) {
            Some(f) => f.1,
            None => {
                let l = d.it.lines.get(p.input);
                let fresh = l.is_none_or(|l| *l < p.line);
                p.fresh.push((m, fresh));
                if fresh {
                    d.touch(p.now);
                    let d = &mut d.it;
                    if reports && !new {
                        Register::returned(d, p, away);
                    }
                    d.lines.insert(p.input.into(), p.line);
                    d.events += 1;
                    if reports && p.t - d.last >= forgotten {
                        d.news.again = Some(watched);
                        d.news.learned = false;
                    }
                    (d.first, d.last) = (d.first.min(p.t), d.last.max(p.end));
                    d.watched_last = watched;
                    if reports {
                        Register::shown(d, p, watched);
                    }
                }
                fresh
            }
        };
        fresh.then_some(&mut d.it)
    }

    /// Makes a place, if need be that of a device that has been away for too
    /// long.
    fn place(&mut self, made_up: bool, now: Instant) -> bool {
        if self.count(made_up) < self.places(made_up) {
            return true;
        }
        let k = usize::from(made_up);
        if self.watched < self.full_until[k] {
            return false;
        }
        let same = self.devices().filter(|d| d.mac.is_local() == made_up);
        let ends = same.filter_map(|d| Some((d.keeps_place_until(&self.set)?, d.mac)));
        match ends.min() {
            Some((end, m)) if end < self.watched => {
                self.drop_device(m, now);
                true
            }
            other => {
                self.full_until[k] = other.map_or(i64::MAX, |x| x.0);
                false
            }
        }
    }

    /// Whose an address is at `t`. Routers that the settings name have none of
    /// what they pass on. One that only looks like a router still counts.
    pub(crate) fn whose(&self, a: IpAddr, t: i64) -> Whose {
        let all = self.by_addr.get(&a).map_or(&[][..], |v| v);
        let all = all.iter().filter(|m| !self.set.routers.contains(m));
        whose(all.filter_map(|m| self.get(*m)), a, t)
    }

    /// The device behind an address if there is no doubt, and whether it was
    /// given the address.
    fn user(&self, a: IpAddr, t: i64) -> Option<(Mac, bool)> {
        match self.whose(a, t) {
            Whose::Given(m) => Some((m, true)),
            Whose::Seen(m) => Some((m, false)),
            Whose::Disputed | Whose::Unknown => None,
        }
    }

    /// Who is using an address at `t`, and how sure that is. `vlan` is that of the event, if
    /// it tells where the address is.
    pub fn user_of(&self, a: IpAddr, vlan: Option<u16>, t: i64) -> User<'_> {
        let a = folded(a);
        if self.who(Some(a), vlan) != Who::Home {
            return User::Guest;
        }
        let (m, sure) = match self.whose(a, t) {
            Whose::Given(m) => (m, true),
            Whose::Seen(m) => (m, false),
            Whose::Disputed => return User::Disputed,
            Whose::Unknown => return User::Unknown,
        };
        match self.get(m) {
            None => User::Unknown,
            Some(d) if self.passes_on(m) => User::PassesOn(d),
            Some(d) if sure => User::Sure(d),
            Some(d) => User::Seen(d),
        }
    }

    /// Every device that may be using an address at `t`, also routers that the settings
    /// name. For saying whose it may be, never for deciding it.
    pub fn users_of(&self, a: IpAddr, t: i64) -> impl Iterator<Item = &Device> {
        let a = folded(a);
        let all = self.by_addr.get(&a).map_or(&[][..], |v| v);
        let all = all.iter().filter_map(|m| self.get(*m));
        all.filter(move |d| d.uses(a, t).is_some())
    }

    /// Every device that may have had an address at any time from `from` to `to`, and
    /// whether it passes on the traffic of others. None if it is a guest's, or if nobody
    /// here knows. As with [`Register::user_of`], what the settings call a router has
    /// none.
    ///
    /// The past is known as far as the periods go that are kept of each device, so not of
    /// one that was deleted. If somebody is known for an IPv4 address, whoever had more of
    /// these at that time than are kept may have had it as well, see [`Device::used`] for
    /// which it is. IPv6 addresses change so often that this is not said of them, and neither
    /// is it of one that passes on traffic. A device
    /// counts until its lease ends, or for a day after it was last seen: that it gave the
    /// address back sooner is not kept, because anybody can say so in its name.
    pub fn had(&self, a: IpAddr, from: i64, to: i64) -> Vec<(&Device, bool)> {
        let a = folded(a);
        if self.who(Some(a), None) != Who::Home {
            return vec![];
        }
        let all = self.by_addr.get(&a).map_or(&[][..], |v| v).iter();
        let of = |m: &Mac| self.get(*m).filter(|_| !self.set.routers.contains(m));
        let known = all.filter_map(of).filter(|d| d.used(a, from, to));
        let mut out: Vec<_> = known.map(|d| (d, self.passes_on(d.mac))).collect();
        if a.is_ipv4() && !out.is_empty() {
            let more = self.more_addrs.iter().filter_map(of);
            let more = more.filter(|d| d.used_others(from, to) && !d.used(a, from, to));
            // A gateway shows those of everybody behind it, and nobody would be sure here.
            let more = more.filter(|d| !self.passes_on(d.mac));
            out.extend(more.map(|d| (d, self.passes_on(d.mac))));
        }
        out
    }

    fn hold(&mut self, p: &mut Pass, new_line: bool, m: Mac, a: Address) {
        let addr = a.addr;
        if let Some(d) = self.visit(p, new_line, m, true) {
            let gone = d.hold(a);
            let has = d.addresses.iter().any(|x| x.addr == addr);
            if d.others_until.is_some() {
                self.more_addrs.insert(m);
            }
            for g in gone {
                unindex(&mut self.by_addr, g, m);
            }
            if has {
                index(&mut self.by_addr, addr, m);
            }
        }
    }

    /// Something that knows says that `m` has this address and these names.
    fn told(
        &mut self,
        p: &mut Pass,
        new_line: bool,
        m: Mac,
        addr: Option<IpAddr>,
        until: Option<i64>,
        names: &[(Option<&str>, NamedBy)],
    ) -> Option<&mut Device> {
        if let Some(addr) = addr.map(folded).filter(|a| !nobody(*a)) {
            let a = Address {
                addr,
                how: How::Given,
                from: p.t,
                to: p.end,
                until,
            };
            self.hold(p, new_line, m, a);
        }
        let t = p.end;
        let d = self.visit(p, new_line, m, true)?;
        for (text, by) in names {
            d.name(*text, *by, t);
        }
        Some(d)
    }

    fn dhcp(&mut self, p: &mut Pass, new_line: bool, x: &Dhcp, vlan: Option<u16>) {
        let Some(m) = x.client_mac.filter(|m| real(*m)) else {
            return;
        };
        // That a device gives an address back is not looked at: anybody can say
        // so in its name.
        let ack = x.messages.iter().any(|m| m == "ACK");
        let known = &self.set.dhcp_servers;
        let known = known.is_empty() || x.server.is_some_and(|s| known.contains(&folded(s)));
        let given = x.assigned.filter(|_| ack && known).map(folded);
        // What it asks for or claims is not what it has, but tells a guest.
        let near = [x.assigned, x.client, x.requested];
        let near = near.into_iter().flatten().map(folded);
        let guest = near.into_iter().find(|a| self.set.is_guest(*a));
        let who = self.who(given.or(guest), vlan);
        if ack && !known && new_line && who != Who::Guest {
            self.general.it.other_servers += 1;
            self.general.touch(p.now);
        }
        if !self.admit(p, new_line, m, who) {
            return;
        }
        let names = [
            (x.host_name.as_deref(), NamedBy::Itself),
            (x.client_fqdn.as_deref(), NamedBy::Itself),
        ];
        let lease = x.lease_secs.filter(|_| known);
        let until = lease.map(|s| p.end.saturating_add(s.min(LEASE) as i64 * SECOND));
        // It may ask for what it had as a guest.
        let home = |a: &IpAddr| self.who(Some(folded(*a)), vlan) == Who::Home;
        let requested = x.requested.filter(home);
        let server = x.server.filter(|_| known).filter(home);
        let t = p.end;
        let Some(d) = self.told(p, new_line, m, given, until, &names) else {
            return;
        };
        let h = d.dhcp.get_or_insert_default();
        h.exchanges += 1;
        if t >= h.last {
            h.last = t;
            h.lease_secs = lease.or(h.lease_secs);
            h.server = server.or(h.server);
            h.requested = requested.or(h.requested);
            h.messages = x.messages.iter().take(8).map(|m| clean(m, 16)).collect();
        }
    }

    /// A contact is written down for the hardware address in the packet, never
    /// for another one that has the address: that may be somebody else.
    fn connection(&mut self, p: &mut Pass, new_line: bool, c: &Contact) {
        let [client, server] = c.ends.map(|e| self.end(p, new_line, e, c.vlan));
        let (to, port) = (c.ends[1].addr, c.port);
        if !c.answered || nobody(to) || self.maybe_guest(to, c.vlan) {
            return;
        }
        if let Some((m, given)) = client {
            // What is behind a router is not the router.
            let sure = server.filter(|s| !self.behind(s.0, s.1, to, p.t));
            let to = match sure.or_else(|| self.user(to, p.t)) {
                Some((s, _)) => To::Device(s),
                None => To::Address(to),
            };
            if to != To::Device(m) {
                self.reaches(p, new_line, c, (m, given), to);
            }
        }
        if let (Some((m, given)), Some(port), true) = (server, port, c.service)
            && client.is_none_or(|x| x.0 != m)
        {
            self.serves(p, new_line, c, (m, given), port);
        }
        if new_line {
            self.disputed_ends(p, c, [client.is_some(), server.is_some()]);
        }
    }

    /// Notes what a connection shows about the device at one end. Returns for
    /// whom the contact counts, and whether as one it was given the address of.
    fn end(
        &mut self,
        p: &mut Pass,
        new_line: bool,
        e: End,
        vlan: Option<u16>,
    ) -> Option<(Mac, bool)> {
        let who = self.who(Some(e.addr), vlan);
        // Whoever sends a frame chooses where to, so only an answer shows that
        // somebody is there.
        let Some(m) = e.mac.filter(|_| e.spoke) else {
            let user = self.user(e.addr, p.t);
            return user.filter(|_| who == Who::Home && !nobody(e.addr));
        };
        let listed = self.set.routers.contains(&m);
        let near = link_local(e.addr);
        let outside = e.addr.is_ipv4() && !nobody(e.addr) && !near && !self.inside(e.addr);
        if !self.admit(p, new_line, m, who) {
            // That a router is there and passes on traffic is no guest's
            // business. Nothing else is written down.
            if listed {
                self.visit(p, new_line, m, true);
            }
            if outside && who == Who::Unsure {
                self.passing(p, new_line, m, e.addr);
            }
            return None;
        }
        let t = p.end;
        if let (Some(d), Some(v)) = (self.visit(p, new_line, m, true), vlan) {
            d.vlan(v, t);
        }
        if nobody(e.addr) {
            return Some((m, false));
        }
        // An IPv6 address from outside looks like one from inside, unless the
        // network is listed.
        if outside {
            self.passing(p, new_line, m, e.addr);
            return None;
        }
        self.placed(p, m, e, vlan);
        let is = |f: &dyn Fn(&Device) -> bool| self.get(m).is_some_and(f);
        let had = is(&|d| d.had(e.addr, p.t));
        let leased = is(&|d| d.leased(e.addr, p.t));
        // What was seen without a lease goes on beside one. Otherwise a short
        // false lease would make an address free that is in use.
        let seen = !leased || is(&|d| d.seen(e.addr, p.t));
        for (how, it) in [(How::Given, leased), (How::Seen, seen)] {
            let a = Address {
                addr: e.addr,
                how,
                from: p.t,
                to: t,
                until: None,
            };
            if it {
                self.hold(p, new_line, m, a);
            }
        }
        let too_many = self.get(m).is_some_and(|d| d.too_many(&self.set, t));
        if !had && !leased && too_many && !self.set.not_routers.contains(&m) {
            self.passing(p, new_line, m, e.addr);
        }
        let given = self.whose(e.addr, p.t) == Whose::Given(m);
        (given || near || !listed).then_some((m, given))
    }

    fn passing(&mut self, p: &mut Pass, new_line: bool, m: Mac, a: IpAddr) {
        let watched = self.watched;
        let (t, end) = (p.t, p.end);
        let again = !self.passes_on(m);
        if let Some(d) = self.visit(p, new_line, m, false) {
            // What it had between two such times was its own.
            if again {
                d.passing = None;
            }
            let x = d.passing.get_or_insert(Passing {
                first: t,
                last: end,
                watched_last: watched,
            });
            x.last = x.last.max(end);
            x.watched_last = watched;
            self.routes(p, m, a);
        }
    }

    /// Names a device asked for or spoke to. There is no hardware address here.
    fn names(&mut self, p: &mut Pass, new_line: bool, e: &Event) {
        let Some(f) = e.flow else { return };
        let (from, to) = (folded(f.src_ip), folded(f.dst_ip));
        let vlan = e.link.and_then(|l| l.vlan);
        if nobody(to) || self.who(Some(from), vlan) != Who::Home {
            return;
        }
        let (m, given) = match self.whose(from, p.t) {
            Whose::Given(m) => (m, true),
            Whose::Seen(m) => (m, false),
            Whose::Unknown => return,
            Whose::Disputed => {
                if new_line {
                    self.general.it.in_dispute += 1;
                    self.general.touch(p.now);
                    self.unclear(p, from);
                }
                return;
            }
        };
        self.asks(p, (m, given), from);
    }

    fn new_day(&mut self, day: i32, now: Instant) {
        if day <= self.general.it.guests.day {
            return;
        }
        let n = self.guests_today();
        let g = &mut self.general.it.guests;
        if g.day != 0 {
            g.days.push((g.day, n));
        }
        let old = g.days.len().saturating_sub(GUEST_DAYS);
        g.days.drain(..old);
        g.seen.clear();
        g.day = day;
        g.salt = RandomState::new().hash_one(day);
        self.general.touch(now);
    }

    fn guest(&mut self, p: &mut Pass, new_line: bool, m: Mac) {
        let day = day_of(p.t);
        self.new_day(day, p.now);
        let g = &mut self.general.it.guests;
        // Yesterday's are counted.
        if day < g.day || !new_line {
            return;
        }
        let h = hash(g.salt, m);
        if g.seen.contains(&h) {
            return;
        }
        if g.seen.len() < GUESTS {
            g.seen.insert(h);
        } else {
            g.more += 1;
        }
        self.general.touch(p.now);
    }

    /// Guests of the day so far, without the routers of their network.
    fn guests_today(&self) -> usize {
        let g = &self.general.it.guests;
        let known = self.devices.keys().filter(|m| self.passes_on(**m));
        let listed = self.set.routers.iter();
        let routers: BTreeSet<u64> = known.chain(listed).map(|m| hash(g.salt, *m)).collect();
        g.seen.difference(&routers).count()
    }

    /// Addresses that more than one device may be using now.
    fn disputed(&self) -> usize {
        let several = self.by_addr.iter().filter(|(_, v)| v.len() > 1);
        several
            .filter(|(a, _)| self.whose(**a, self.wall) == Whose::Disputed)
            .count()
    }

    /// Numbers only. The status is stored in the index, and what a device is
    /// called or does has no business there.
    pub fn status(&self) -> Value {
        let g = &self.general.it;
        let n = |f: &dyn Fn(&Device) -> bool| self.devices().filter(|d| f(d)).count();
        let last = g.guests.days.last().map(|d| d.1);
        json!({
            "devices": n(&|d| !d.mac.is_local()),
            "made_up": n(&|d| d.mac.is_local()),
            "confirmed": n(&|d| d.confirmed.is_some()),
            "with_a_kind": n(&|d| d.kind.is_some()),
            "passing_on": n(&|d| self.passes_on(d.mac)),
            "places": self.set.devices,
            "places_made_up": self.set.made_up,
            "events_without_room": g.without_room[0],
            "events_without_room_made_up": g.without_room[1],
            "facts_without_room": self.devices().map(|d| d.not_kept).sum::<u64>(),
            "dropped": g.dropped,
            "guests_today": self.guests_today(),
            "guests_the_day_before": last,
            "guest_events_without_room": g.guests.more,
            "without_address": g.unplaced,
            "disputed_addresses": self.disputed(),
            "events_in_dispute": g.in_dispute,
            "leases_from_other_servers": g.other_servers,
            "lines_seen_before": self.seen_before,
            "odd_time": self.odd_time,
            "unreadable_files": self.unreadable_files,
            "save_errors": self.save_errors,
            "reports": self.telling(),
        })
    }
}

fn index(by: &mut HashMap<IpAddr, Vec<Mac>>, a: IpAddr, m: Mac) {
    let v = by.entry(a).or_default();
    if !v.contains(&m) {
        v.push(m);
    }
}

fn unindex(by: &mut HashMap<IpAddr, Vec<Mac>>, a: IpAddr, m: Mac) {
    if let Some(v) = by.get_mut(&a) {
        v.retain(|x| *x != m);
        if v.is_empty() {
            by.remove(&a);
        }
    }
}
