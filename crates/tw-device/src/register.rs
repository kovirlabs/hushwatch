//! What an event says about which device, and the limits on the whole.

use crate::device::{Address, Device, Held, How, LONG, NamedBy, Passing, To, day_of, held};
use crate::{DAY, SECOND, Settings};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha1::{Digest, Sha1};
use std::collections::{BTreeMap, BTreeSet, HashMap};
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
    dropped: u64,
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
    internal: Vec<IpNet>,
    pub(crate) watched: i64,
    ticked: Instant,
    /// The time by this machine's clock when it was last told.
    wall: i64,
    swept: Option<i64>,
    pub(crate) devices: HashMap<Mac, Kept<Device>>,
    /// Who has or had an address.
    by_addr: HashMap<IpAddr, Vec<Mac>>,
    pub(crate) general: Kept<General>,
    /// No device makes way before this (watched), for each kind.
    full_until: [i64; 2],
    /// Devices whose files are to be removed.
    pub(crate) remove: BTreeSet<Mac>,
    /// Save everything that is unsaved since this moment.
    pub(crate) hurry: Option<Instant>,
    seen_before: u64,
    odd_time: u64,
    pub(crate) unreadable_files: u64,
    pub(crate) save_errors: u64,
}

/// One line on its way through the register.
struct Pass<'a> {
    input: &'a str,
    line: u64,
    /// When it began and was last seen.
    t: i64,
    end: i64,
    now: Instant,
    /// Whether the line is new for the devices it was about so far.
    fresh: Vec<(Mac, bool)>,
}

/// One end of a connection.
#[derive(Clone, Copy)]
struct End {
    addr: IpAddr,
    mac: Option<Mac>,
    /// It has sent something, so it exists.
    spoke: bool,
}

/// A connection with the side first that asked, and what is known of it.
struct Contact {
    ends: [End; 2],
    proto: u8,
    port: Option<u16>,
    vlan: Option<u16>,
    /// The first side asked and the other one answered.
    answered: bool,
    /// The other side offers a service there.
    service: bool,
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
    let real = |m: Option<Mac>| m.filter(|m| !m.is_group() && m.0 != [0; 6]);
    Some(Contact {
        ends: [
            End {
                addr: folded(f.src_ip),
                mac: real(link.src_mac),
                spoke: spoke[0],
            },
            End {
                addr: folded(f.dst_ip),
                mac: real(link.dst_mac),
                spoke: spoke[1],
            },
        ],
        proto: f.proto,
        port: f.dst_port,
        vlan: link.vlan,
        answered: answered && ports,
        service: service && ports,
    })
}

/// An IPv4 address, also when it is written as an IPv6 one.
fn folded(a: IpAddr) -> IpAddr {
    a.to_canonical()
}

/// Whether it only counts between neighbours. Everybody can make one up.
fn link_local(a: IpAddr) -> bool {
    match a {
        IpAddr::V4(x) => x.is_link_local(),
        IpAddr::V6(x) => x.is_unicast_link_local(),
    }
}

/// Whether it is the address of nobody in particular.
fn nobody(a: IpAddr) -> bool {
    a.is_unspecified()
        || a.is_multicast()
        || a.is_loopback()
        || matches!(a, IpAddr::V4(x) if x.is_broadcast())
}

impl Register {
    pub fn new(set: Settings, internal: Vec<IpNet>, now: Instant) -> Register {
        Register {
            set,
            internal,
            watched: 0,
            ticked: now,
            wall: 0,
            swept: None,
            devices: HashMap::new(),
            by_addr: HashMap::new(),
            general: Kept::new(General::default()),
            full_until: [0; 2],
            remove: BTreeSet::new(),
            hurry: None,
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
        all.sort_by_key(|d| {
            let long = d.watched_last - d.watched_first >= LONG;
            (d.confirmed.is_none(), !long, -d.watched_last, d.mac)
        });
        for d in all {
            self.watched = self.watched.max(d.watched);
            let made_up = d.mac.is_local();
            if d.confirmed.is_none() && self.count(made_up) >= self.places(made_up) {
                self.general.it.dropped += 1;
                self.remove.insert(d.mac);
                continue;
            }
            for a in &d.addresses {
                index(&mut self.by_addr, a.addr, d.mac);
            }
            self.devices.insert(d.mac, Kept::new(d));
        }
        self.forget_guests();
    }

    /// Whether this says for certain that a device is no guest. While nobody
    /// here can be one, everything does.
    fn no_guest(&self, a: Option<IpAddr>, vlan: Option<u16>) -> bool {
        if self.set.guest_networks.is_empty() {
            return true;
        }
        if a.is_some_and(|a| self.set.is_guest(a)) {
            return false;
        }
        if let Some(v) = vlan
            && !self.set.guest_vlans.is_empty()
        {
            return !self.set.guest_vlans.contains(&v);
        }
        // Guests have IPv6 too. As long as no such network of theirs is known,
        // no IPv6 address tells anything.
        let told =
            |a: &IpAddr| a.is_ipv4() || self.set.guest_networks.iter().any(|n| n.addr().is_ipv6());
        a.is_some_and(|a| !nobody(a) && !link_local(a) && self.inside(a) && told(&a))
    }

    fn inside(&self, a: IpAddr) -> bool {
        self.internal.iter().any(|n| n.contains(&a))
    }

    /// Forgets what was written down about guests before the settings said
    /// which networks are theirs. Devices the owner has confirmed stay.
    fn forget_guests(&mut self) {
        if self.set.guest_networks.is_empty() {
            return;
        }
        let now = self.ticked;
        let gone = self.devices().filter(|d| {
            let home = d
                .addresses
                .iter()
                .any(|a| self.no_guest(Some(a.addr), None))
                || d.vlans.iter().any(|v| self.no_guest(None, Some(v.0)));
            let guest = d.addresses.iter().any(|a| self.set.is_guest(a.addr))
                || d.vlans.iter().any(|v| self.set.guest_vlans.contains(&v.0));
            d.confirmed.is_none() && !home && (guest || d.passing.is_none())
        });
        let gone: BTreeSet<Mac> = gone.map(|d| d.mac).collect();
        for m in &gone {
            self.drop_device(*m, now);
        }
        for (m, k) in &mut self.devices {
            let (set, d) = (&self.set, &mut k.it);
            let n = d.talks.len() + d.addresses.len();
            d.talks.retain(|x| match &x.to {
                To::Address(a) => !set.is_guest(*a),
                To::Device(m) => !gone.contains(m),
                To::Name(_) => true,
            });
            if d.confirmed.is_none() {
                for a in d.addresses.iter().filter(|a| set.is_guest(a.addr)) {
                    unindex(&mut self.by_addr, a.addr, *m);
                }
                d.addresses.retain(|a| !set.is_guest(a.addr));
            }
            if n != d.talks.len() + d.addresses.len() {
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
        for d in self.devices.values_mut() {
            if d.it.drop_talks(first) {
                d.touch(now);
            }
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
            if n != d.it.talks.len() {
                d.touch(now);
            }
        }
        let g = &mut self.general.it;
        g.floor = g.lines.clone();
        Ok(format!(
            "{mac} is deleted. If it is still on the network, it will be listed again as new"
        ))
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
        let believe = |t: &i64| (wall - BACK..=wall + AHEAD).contains(t);
        let told = e.ts_micros.filter(believe);
        // A long connection may have begun before what is believed.
        let end = e.end_micros.filter(believe);
        self.odd_time += u64::from(told.or(end).is_none());
        let t = told.or(end).unwrap_or(wall).min(wall);
        let mut p = Pass {
            input,
            line,
            t,
            end: end.unwrap_or(t).min(wall).max(t),
            now,
            fresh: vec![],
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
            self.dhcp(&mut p, new_line, d);
        } else if let Some(c) = &e.client {
            let who = [(c.host_name.as_deref(), NamedBy::Itself)];
            let names = [who[0], (c.alias.as_deref(), NamedBy::Gateway)];
            if let Some(m) = c.mac {
                self.told(&mut p, new_line, m, c.addr, None, &names);
            }
        } else if let Some(c) = contact(e) {
            self.connection(&mut p, new_line, &c);
        } else if matches!(e.kind.as_str(), "dns" | "ssl" | "tls" | "http")
            && matches!(e.source, Source::Zeek | Source::Suricata)
        {
            self.names(&mut p, e);
        }
        if !p.fresh.is_empty() && p.fresh.iter().all(|f| !f.1) {
            self.seen_before += 1;
        }
    }

    /// The device, if this line is new for it. Makes a record if there is none,
    /// there is room, and `create`.
    fn visit(&mut self, p: &mut Pass, new_line: bool, m: Mac, create: bool) -> Option<&mut Device> {
        if !self.devices.contains_key(&m) {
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
                    self.general.touch(p.now);
                }
                return None;
            }
            // It is back: its old file is overwritten, not removed.
            self.devices
                .insert(m, Kept::new(Device::new(m, p.t, self.watched)));
        }
        let watched = self.watched;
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
                    d.lines.insert(p.input.into(), p.line);
                    d.events += 1;
                    (d.first, d.last) = (d.first.min(p.t), d.last.max(p.end));
                    d.watched_last = watched;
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

    /// Whose an address is at `t`, as far as somebody was given it.
    fn held(&self, a: IpAddr, t: i64) -> Held {
        let all = self.by_addr.get(&a).map_or(&[][..], |v| v);
        let all = all.iter().filter_map(|m| self.get(*m));
        held(all, a, t, |d| d.passes_on(&self.set, self.watched))
    }

    /// The device behind an address, if there is no doubt, and whether it was
    /// given the address.
    fn by_addr(&self, a: IpAddr, t: i64) -> Option<(Mac, bool)> {
        match self.held(a, t) {
            Held::By(m) => return Some((m, true)),
            Held::Disputed => return None,
            Held::Nobody => {}
        }
        let all = self.by_addr.get(&a)?.iter().filter_map(|m| self.get(*m));
        let (routers, others): (Vec<_>, Vec<_>) = all
            .filter(|d| d.holds(a, How::Seen, t).is_some())
            .partition(|d| d.passes_on(&self.set, self.watched));
        // One forged packet makes a router of a device. So what it had before
        // stays with it, unless there is somebody else.
        let before = |d: &&&Device| d.knew(a, t) && !d.too_many(&self.set, t);
        let all = match others.len() {
            0 => routers.iter().filter(before).map(|d| d.mac).collect(),
            _ => others.iter().map(|d| d.mac).collect::<Vec<_>>(),
        };
        match all[..] {
            [m] => Some((m, false)),
            _ => None,
        }
    }

    fn hold(&mut self, p: &mut Pass, new_line: bool, m: Mac, a: Address, since: Option<i64>) {
        let addr = a.addr;
        if let Some(d) = self.visit(p, new_line, m, true) {
            let gone = d.hold(a, since);
            let has = d.addresses.iter().any(|x| x.addr == addr);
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
        let addr = addr.map(folded).filter(|a| !nobody(*a));
        if m.is_group() || m.0 == [0; 6] {
            return None;
        }
        if addr.is_some_and(|a| self.set.is_guest(a)) {
            self.guest(p, new_line, m);
            return None;
        }
        // It may be a guest: only what is known already is seen again.
        let unplaced = !self.no_guest(addr, None);
        if unplaced && !self.devices.contains_key(&m) {
            if new_line {
                self.general.it.unplaced += 1;
                self.general.touch(p.now);
            }
            return None;
        }
        if unplaced {
            self.visit(p, new_line, m, false);
            return None;
        }
        if let Some(addr) = addr {
            let others = self.by_addr.get(&addr).into_iter().flatten();
            let others = others.filter(|x| **x != m).filter_map(|x| self.get(*x));
            let since = others.filter_map(|d| d.holds(addr, How::Given, p.t));
            let since = since.map(|x| x.from).max();
            let a = Address {
                addr,
                how: How::Given,
                from: p.t,
                to: p.end,
                until,
                released: None,
            };
            self.hold(p, new_line, m, a, since);
        }
        let t = p.end;
        let d = self.visit(p, new_line, m, true)?;
        for (text, by) in names {
            d.name(*text, *by, t);
        }
        Some(d)
    }

    fn dhcp(&mut self, p: &mut Pass, new_line: bool, x: &Dhcp) {
        let Some(m) = x.client_mac else { return };
        let ack = x.messages.iter().any(|m| m == "ACK");
        let lease = x.lease_secs.map(|s| s.min(LEASE) as i64 * SECOND);
        let known = &self.set.dhcp_servers;
        let known = known.is_empty() || x.server.is_some_and(|s| known.contains(&folded(s)));
        let given = x.assigned.filter(|_| ack && known);
        // What it asks for or claims is not what it has, but tells a guest.
        let near = [x.assigned, x.client, x.requested];
        if let Some(a) = near.into_iter().flatten().find(|a| self.set.is_guest(*a))
            && given.is_none()
        {
            self.told(p, new_line, m, Some(a), None, &[]);
            return;
        }
        if ack && !known && new_line {
            self.general.it.other_servers += 1;
            self.general.touch(p.now);
        }
        let says = |k: &str| x.messages.iter().any(|m| m == k);
        if !ack && (says("RELEASE") || says("DECLINE")) {
            let t = p.t;
            if let Some(d) = self.visit(p, new_line, m, false) {
                for a in [x.client, x.requested].into_iter().flatten() {
                    d.release(folded(a), t);
                }
            }
        }
        // The names of an exchange without an address are kept if nobody here
        // can be a guest.
        let names = [
            (x.host_name.as_deref(), NamedBy::Itself),
            (x.client_fqdn.as_deref(), NamedBy::Itself),
        ];
        let until = lease.map(|l| p.end.saturating_add(l));
        let (t, server) = (p.end, x.server.filter(|_| known));
        // It may be what it had as a guest.
        let requested = x.requested.filter(|a| !self.set.is_guest(*a));
        let Some(d) = self.told(p, new_line, m, given, until, &names) else {
            return;
        };
        let h = d.dhcp.get_or_insert_default();
        h.exchanges += 1;
        if t >= h.last {
            h.last = t;
            h.lease_secs = x.lease_secs.filter(|_| known).or(h.lease_secs);
            h.server = server.or(h.server);
            h.requested = requested.or(h.requested);
            h.messages = x.messages.iter().take(8).map(|m| clean(m, 16)).collect();
        }
    }

    fn connection(&mut self, p: &mut Pass, new_line: bool, c: &Contact) {
        let guest_vlan = c.vlan.is_some_and(|v| self.set.guest_vlans.contains(&v));
        let who = c.ends.map(|e| {
            if self.set.is_guest(e.addr) {
                if let Some(m) = e.mac.filter(|_| e.spoke) {
                    self.guest(p, new_line, m);
                }
                return None;
            }
            if guest_vlan {
                return None;
            }
            let who = self.end(p, new_line, e, c.vlan);
            who.filter(|w| self.devices.contains_key(&w.0))
        });
        let [client, server] = who;
        let (to, port) = (c.ends[1].addr, c.port);
        if !c.answered
            || nobody(to)
            || self.maybe_guest(to, c.vlan)
            || client == server && client.is_some()
        {
            return;
        }
        let max = self.set.destinations;
        if let Some((m, given)) = client {
            // What is behind a router is not the router.
            let sure = server.filter(|s| s.1 || !self.passes_on(s.0));
            let to = sure.map_or(To::Address(to), |s| To::Device(s.0));
            let day = day_of(p.end);
            if let Some(d) = self.visit(p, new_line, m, false) {
                d.talks_to(to, day, given, max);
            }
        }
        if let (Some((m, given)), Some(port), true) = (server, port, c.service) {
            let day = day_of(p.end);
            if let Some(d) = self.visit(p, new_line, m, false) {
                d.offers(c.proto, port, day, given);
            }
        }
    }

    /// Whether a destination can be a guest's address. One outside is not.
    fn maybe_guest(&self, a: IpAddr, vlan: Option<u16>) -> bool {
        self.set.is_guest(a) || (link_local(a) || self.inside(a)) && !self.no_guest(Some(a), vlan)
    }

    /// Finds the device at one end of a connection, and notes what it shows
    /// about it. Returns also whether it was given its address.
    fn end(
        &mut self,
        p: &mut Pass,
        new_line: bool,
        e: End,
        vlan: Option<u16>,
    ) -> Option<(Mac, bool)> {
        // Whoever sends a frame chooses where to, so only an answer shows that
        // somebody is there.
        let Some(m) = e.mac.filter(|_| e.spoke) else {
            return self.by_addr(e.addr, p.t).filter(|_| !nobody(e.addr));
        };
        let t = p.end;
        let near = link_local(e.addr);
        let outside = e.addr.is_ipv4() && !nobody(e.addr) && !near && !self.inside(e.addr);
        if self.no_guest(Some(e.addr), vlan) || self.set.routers.contains(&m) {
            if let (Some(d), Some(v)) = (self.visit(p, new_line, m, true), vlan) {
                d.vlan(v, t);
            }
        } else {
            // It may be a guest: only what is known already is seen again.
            if !self.devices.contains_key(&m) {
                if new_line {
                    self.general.it.unplaced += 1;
                    self.general.touch(p.now);
                }
                return None;
            }
            self.visit(p, new_line, m, false);
            if !outside {
                return None;
            }
        }
        if nobody(e.addr) {
            return Some((m, false));
        }
        // What it had goes on. If somebody else was given it since, that shows
        // that two have it.
        let had = |how| {
            self.get(m)
                .is_some_and(|d| d.holds(e.addr, how, p.t).is_some())
        };
        let leased = had(How::Given);
        let router = self.passes_on(m);
        let knows = self.get(m).is_some_and(|d| d.knows(e.addr, p.t));
        let a = Address {
            addr: e.addr,
            how: if leased { How::Given } else { How::Seen },
            from: p.t,
            to: t,
            until: None,
            released: None,
        };
        if leased || knows && !router {
            self.hold(p, new_line, m, a.clone(), None);
        }
        let others = match self.held(e.addr, p.t) {
            Held::By(x) if x == m => return Some((m, true)),
            Held::Disputed if leased || knows && !router => return Some((m, false)),
            Held::Nobody => false,
            _ => !near,
        };
        // An IPv6 address from outside looks like one from inside, unless the
        // network is listed.
        if others && router && self.get(m).is_some_and(|d| d.knew(e.addr, p.t)) {
            // It had the address before it was taken for a router, and the other
            // one after. That proves nothing, and nobody can say whose it is.
            self.hold(p, new_line, m, a, None);
            return None;
        }
        if others || outside {
            self.passing(p, new_line, m);
            return self.by_addr(e.addr, p.t);
        }
        self.hold(p, new_line, m, a, None);
        // Only this is a sign that it still passes on traffic. Its own address
        // is none, or one forged packet would last for as long as it talks.
        let too_many = self.get(m).is_some_and(|d| d.too_many(&self.set, t));
        if too_many && !self.set.not_routers.contains(&m) {
            self.passing(p, new_line, m);
        } else if !router {
            return Some((m, false));
        }
        if near {
            return Some((m, false));
        }
        self.by_addr(e.addr, p.t)
    }

    fn passing(&mut self, p: &mut Pass, new_line: bool, m: Mac) {
        let watched = self.watched;
        let (t, end) = (p.t, p.end);
        let again = !self.passes_on(m);
        if let Some(d) = self.visit(p, new_line, m, false) {
            // What it had between two such times is its own.
            if again {
                d.passing = None;
            }
            let x = d.passing.get_or_insert(Passing {
                first: t,
                last: end,
                watched_last: watched,
            });
            (x.first, x.last) = (x.first.min(t), x.last.max(end));
            x.watched_last = watched;
        }
    }

    /// Names a device asked for or spoke to.
    fn names(&mut self, p: &mut Pass, e: &Event) {
        let Some(f) = e.flow else { return };
        let (from, to) = (folded(f.src_ip), folded(f.dst_ip));
        if nobody(to) || self.set.is_guest(from) {
            return;
        }
        let Some((m, given)) = self.by_addr(from, p.t) else {
            return;
        };
        let (day, max) = (day_of(p.end), self.set.destinations);
        if let Some(d) = self.visit(p, false, m, false) {
            for to in e.domains.iter().filter_map(|n| To::name(n)) {
                d.talks_to(to, day, given, max);
            }
        }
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

    /// Addresses that two devices claim now.
    fn disputed(&self) -> usize {
        let several = self.by_addr.iter().filter(|(_, v)| v.len() > 1);
        several
            .filter(|(a, _)| self.held(**a, self.wall) == Held::Disputed)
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
            "leases_from_other_servers": g.other_servers,
            "lines_seen_before": self.seen_before,
            "odd_time": self.odd_time,
            "unreadable_files": self.unreadable_files,
            "save_errors": self.save_errors,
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
