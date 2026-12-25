//! One list in memory: many marks in little space, found in the same time
//! however many there are.
//!
//! The bytes of all marks lie one after another. A table of numbers, filled by a
//! hash with a key of its own for each list, leads to them, and what is found is
//! compared byte by byte. So nobody can write a list that makes marks collide.

use std::collections::BTreeMap;
use std::hash::{BuildHasher, Hasher, RandomState};
use std::net::IpAddr;

/// What the bytes of a mark mean. The same bytes in two spaces are two marks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Space {
    Address,
    AddressPort,
    /// The address alone of an entry that also has a port.
    PortOfAddress,
    Domain,
    Url,
    /// Name of a link.
    UrlName,
    /// Address and port of a link.
    UrlAddress,
    Certificate,
    Ja3,
    Ja4,
    File,
}

const SPACES: usize = 11;
/// In the order of [`Space`].
const SPACE_NAMES: [&str; SPACES] = [
    "address",
    "address_port",
    "port_of_address",
    "domain",
    "url",
    "url_name",
    "url_address",
    "certificate",
    "ja3",
    "ja4",
    "file",
];

/// Never ends.
pub const NEVER: u32 = u32::MAX;

/// What is known of a mark. Times are seconds since 1970.
#[derive(Clone, Copy, Debug)]
pub struct Facts {
    /// The first second in which it does not count any more.
    pub until: u32,
    /// When it was put on the list, or first seen. 0 is unknown.
    pub since: u32,
    /// Index of the name of the malware, or of the local entry.
    pub what: u32,
    /// In percent, if the list gives one.
    pub confidence: Option<u8>,
    /// Sure enough for a vote.
    pub sure: bool,
    /// The site belongs to somebody who was attacked himself.
    pub compromised: bool,
    /// Names under this one count, too.
    pub under: bool,
}

#[derive(Clone, Copy)]
struct Entry {
    at: u32,
    len: u16,
    space: Space,
    facts: Facts,
}

const EMPTY: u32 = u32::MAX;

pub struct Set {
    bytes: Vec<u8>,
    entries: Vec<Entry>,
    /// Indices of `entries`; its length is a power of two.
    table: Vec<u32>,
    hash: RandomState,
    count: [u32; SPACES],
    /// There are names whose entry goes for those under them.
    pub under: bool,
}

/// An address, and a port, as the bytes of a mark.
pub fn address(a: IpAddr, port: Option<u16>) -> ([u8; 18], usize) {
    let mut out = [0; 18];
    let n = match a {
        IpAddr::V4(a) => {
            out[..4].copy_from_slice(&a.octets());
            4
        }
        IpAddr::V6(a) => {
            out[..16].copy_from_slice(&a.octets());
            16
        }
    };
    match port {
        Some(p) => {
            out[n..n + 2].copy_from_slice(&p.to_be_bytes());
            (out, n + 2)
        }
        None => (out, n),
    }
}

impl Default for Set {
    fn default() -> Self {
        Set {
            bytes: vec![],
            entries: vec![],
            table: vec![EMPTY; 16],
            hash: RandomState::new(),
            count: [0; SPACES],
            under: false,
        }
    }
}

impl Set {
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn has(&self, s: Space) -> bool {
        self.count[s as usize] > 0
    }

    pub fn kinds(&self) -> BTreeMap<&'static str, u32> {
        let all = SPACE_NAMES.iter().zip(self.count);
        all.filter(|x| x.1 > 0).map(|(n, c)| (*n, c)).collect()
    }

    fn of(&self, e: &Entry) -> &[u8] {
        &self.bytes[e.at as usize..][..usize::from(e.len)]
    }

    /// Where it is in the table, or the free place where it belongs.
    fn place(&self, space: Space, key: &[u8]) -> usize {
        let mut h = self.hash.build_hasher();
        h.write_u8(space as u8);
        h.write(key);
        let mask = self.table.len() - 1;
        let mut i = h.finish() as usize & mask;
        loop {
            match self.entries.get(self.table[i] as usize) {
                None => return i,
                Some(e) if e.space == space && self.of(e) == key => return i,
                Some(_) => i = (i + 1) & mask,
            }
        }
    }

    pub fn find(&self, space: Space, key: &[u8]) -> Option<&Facts> {
        if !self.has(space) {
            return None;
        }
        let i = self.table[self.place(space, key)] as usize;
        self.entries.get(i).map(|e| &e.facts)
    }

    /// `false` if it was there already. Of the two the stronger one stays with its
    /// own end, so that none is ever made stronger or longer by another.
    pub fn add(&mut self, space: Space, key: &[u8], facts: Facts) -> bool {
        let i = self.place(space, key);
        if let Some(e) = self.entries.get_mut(self.table[i] as usize) {
            let worth = |f: &Facts| (f.sure && !f.compromised, f.until);
            if worth(&facts) > worth(&e.facts) {
                e.facts = facts;
            }
            return false;
        }
        // Settings keep a list far below 4 GiB, and a line below 64 KiB.
        let (Ok(at), Ok(len)) = (u32::try_from(self.bytes.len()), u16::try_from(key.len())) else {
            return false;
        };
        self.bytes.extend_from_slice(key);
        self.table[i] = self.entries.len() as u32;
        self.entries.push(Entry {
            at,
            len,
            space,
            facts,
        });
        self.count[space as usize] += 1;
        self.under |= facts.under;
        if self.entries.len() * 4 > self.table.len() * 3 {
            self.fill(self.table.len() * 2);
        }
        true
    }

    fn fill(&mut self, size: usize) {
        self.table = vec![EMPTY; size];
        for n in 0..self.entries.len() {
            let e = self.entries[n];
            let i = self.place(e.space, self.of(&e));
            self.table[i] = n as u32;
        }
    }

    /// Gives back the room kept for more.
    pub fn done(&mut self) {
        self.bytes.shrink_to_fit();
        self.entries.shrink_to_fit();
    }

    /// How many still count.
    pub fn live(&self, now: u32) -> usize {
        self.entries.iter().filter(|e| now < e.facts.until).count()
    }

    /// Bytes of memory for the marks.
    pub fn memory(&self) -> usize {
        self.bytes.capacity()
            + self.entries.capacity() * size_of::<Entry>()
            + self.table.capacity() * 4
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn facts(until: u32, sure: bool) -> Facts {
        Facts {
            until,
            since: 0,
            what: 0,
            confidence: None,
            sure,
            compromised: false,
            under: false,
        }
    }

    #[test]
    fn finds_all_and_nothing_else() {
        let mut s = Set::default();
        for i in 0..10_000u32 {
            assert!(s.add(Space::Domain, &i.to_be_bytes(), facts(i, true)));
        }
        for i in 0..20_000u32 {
            let f = s.find(Space::Domain, &i.to_be_bytes()).map(|f| f.until);
            assert_eq!(f, (i < 10_000).then_some(i));
            assert!(s.find(Space::File, &i.to_be_bytes()).is_none());
        }
        assert_eq!((s.len(), s.live(5_000)), (10_000, 4_999));
    }

    #[test]
    fn of_two_the_stronger_stays_as_it_is() {
        for turn in [false, true] {
            let mut two = [facts(10, true), facts(90, false)];
            if turn {
                two.reverse();
            }
            let mut s = Set::default();
            assert!(s.add(Space::File, b"x", two[0]));
            assert!(!s.add(Space::File, b"x", two[1]));
            let f = s.find(Space::File, b"x").unwrap();
            assert_eq!((f.until, f.sure, s.len()), (10, true, 1));
        }
    }
}
