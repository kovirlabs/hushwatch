//! Reads the lists of abuse.ch, and plain ones, into a [`Set`].
//!
//! A list is text of strangers. What cannot be read is counted by reason and
//! left out; no line can spoil another. Columns are found by the names in the
//! list's own heading, because they have changed before.

use crate::config::Settings;
use crate::mark::{self, Host, Link, host_port};
use crate::name;
use crate::never::Never;
use crate::set::{Facts, NEVER, Set, Space, address};
use serde::de::{DeserializeSeed, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use tw_event::{clean, parse_timestamp};

/// Longest name of a malware that is kept, in bytes, and how many different ones.
const NAME: usize = 60;
const NAMES: usize = 20_000;
/// More columns than any of the lists has.
const COLUMNS: usize = 64;
const DAY: u32 = 86_400;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Format {
    /// ThreatFox, export as CSV.
    ThreatfoxCsv,
    /// ThreatFox, the answer of its API to `get_iocs`.
    ThreatfoxJson,
    /// URLhaus, database dump as CSV.
    UrlhausCsv,
    /// Feodo Tracker, `ipblocklist.csv`.
    FeodoCsv,
    /// SSLBL, `sslblacklist.csv`.
    SslblCertificateCsv,
    /// SSLBL, `sslipblacklist.csv`.
    SslblAddressCsv,
    /// SSLBL, `ja3_fingerprints.csv`.
    SslblJa3Csv,
    /// One address on each line, also with a port.
    Addresses,
    /// One link on each line.
    Urls,
}

impl Format {
    pub const ALL: [Format; 9] = [
        Format::ThreatfoxCsv,
        Format::ThreatfoxJson,
        Format::UrlhausCsv,
        Format::FeodoCsv,
        Format::SslblCertificateCsv,
        Format::SslblAddressCsv,
        Format::SslblJa3Csv,
        Format::Addresses,
        Format::Urls,
    ];

    pub fn name(self) -> String {
        let v = serde_json::to_value(self).unwrap_or_default();
        v.as_str().unwrap_or("").into()
    }

    /// The names of the columns, `None` for a list without any.
    fn columns(self) -> Option<Columns<&'static str>> {
        let c = Columns::default;
        Some(match self {
            Format::ThreatfoxCsv => Columns {
                value: "ioc_value",
                kind: Some("ioc_type"),
                first: Some("first_seen_utc"),
                last: Some("last_seen_utc"),
                what: Some("malware_printable"),
                confidence: Some("confidence_level"),
                compromised: Some("is_compromised"),
                ..c()
            },
            Format::UrlhausCsv => Columns {
                value: "url",
                first: Some("dateadded"),
                last: Some("last_online"),
                status: Some("url_status"),
                what: Some("tags"),
                ..c()
            },
            Format::FeodoCsv => Columns {
                value: "dst_ip",
                port: Some("dst_port"),
                first: Some("first_seen_utc"),
                last: Some("last_online"),
                what: Some("malware"),
                ..c()
            },
            Format::SslblCertificateCsv => Columns {
                value: "sha1",
                first: Some("listingdate"),
                what: Some("listingreason"),
                ..c()
            },
            Format::SslblAddressCsv => Columns {
                value: "dstip",
                port: Some("dstport"),
                first: Some("firstseen"),
                ..c()
            },
            Format::SslblJa3Csv => Columns {
                value: "ja3_md5",
                first: Some("firstseen"),
                last: Some("lastseen"),
                what: Some("listingreason"),
                ..c()
            },
            _ => return None,
        })
    }

    /// By its description, the list only holds what is bad at this time, so an
    /// old date in it does not mean that an entry is over.
    fn current(self) -> bool {
        matches!(
            self,
            Format::FeodoCsv | Format::SslblAddressCsv | Format::Addresses | Format::Urls
        )
    }
}

/// Where to find what: as the names of columns, then as their numbers.
#[derive(Default)]
struct Columns<T> {
    value: T,
    kind: Option<T>,
    port: Option<T>,
    first: Option<T>,
    last: Option<T>,
    status: Option<T>,
    what: Option<T>,
    confidence: Option<T>,
    compromised: Option<T>,
}

impl Columns<&str> {
    /// `None` if these fields are not the heading. A list without the port or the
    /// kind would be misread, so those must be there; the others may be missing.
    fn find(&self, fields: &[Cow<str>]) -> Option<Columns<usize>> {
        let at = |n: &str| fields.iter().position(|f| f.eq_ignore_ascii_case(n));
        let need = |n: Option<&str>| match n {
            Some(n) => at(n).map(Some),
            None => Some(None),
        };
        let may = |n: Option<&str>| n.and_then(at);
        Some(Columns {
            value: at(self.value)?,
            kind: need(self.kind)?,
            port: need(self.port)?,
            first: may(self.first),
            last: may(self.last),
            status: may(self.status),
            what: may(self.what),
            confidence: may(self.confidence),
            compromised: may(self.compromised),
        })
    }
}

/// What became of a list. `entries` = `used` + `unreadable` + `not_used`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Report {
    pub entries: u64,
    pub used: u64,
    pub unreadable: BTreeMap<&'static str, u64>,
    /// Understood, but never a hit.
    pub not_used: BTreeMap<&'static str, u64>,
    /// Different marks. A link or an address with a port makes two.
    pub marks: usize,
    /// Marks that were there already.
    pub repeated: u64,
    /// Entries that were written so that nobody clicks on them.
    pub refanged: u64,
    /// Different names of malware beyond the limit.
    pub names_over: u64,
}

impl Report {
    pub fn bad(&self) -> u64 {
        self.unreadable.values().sum()
    }
}

/// Why a whole list is of no use.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Useless {
    /// Not the format it should have.
    Format,
    TooManyMarks,
}

pub struct Parsed {
    pub set: Set,
    pub report: Report,
    /// Names of malware. The first is empty.
    pub names: Vec<Box<str>>,
}

/// An entry as written, whatever the format.
#[derive(Default)]
struct Row<'a> {
    value: &'a str,
    kind: Option<&'a str>,
    port: Option<&'a str>,
    first: Option<&'a str>,
    last: Option<&'a str>,
    online: bool,
    what: &'a str,
    confidence: Option<&'a str>,
    compromised: bool,
}

/// Why an entry makes no mark.
enum Not {
    Read(&'static str),
    Used(&'static str),
}

/// `None` for what these lists write when they know nothing.
fn known(s: &str) -> Option<&str> {
    let s = s.trim();
    let nothing = s.is_empty()
        || ["none", "null", "-"]
            .iter()
            .any(|n| s.eq_ignore_ascii_case(n));
    (!nothing).then_some(s)
}

fn seconds(s: Option<&str>) -> Result<Option<u32>, Not> {
    let Some(s) = s.and_then(known) else {
        return Ok(None);
    };
    let s = s.strip_suffix("UTC").unwrap_or(s).trim_end();
    // Some columns have only the day.
    let t = if s.len() == 10 {
        parse_timestamp(&format!("{s} 00:00:00"))
    } else {
        parse_timestamp(s)
    };
    let t = t.and_then(|t| u32::try_from(t / 1_000_000).ok());
    t.map(Some).ok_or(Not::Read("date"))
}

struct Reader<'a> {
    set: &'a Settings,
    never: &'a Never,
    format: Format,
    /// When the list was fetched.
    as_of: u32,
    out: Parsed,
    known: HashMap<Box<str>, u32>,
}

impl Reader<'_> {
    fn row(&mut self, r: Row) -> Result<(), Useless> {
        self.out.report.entries += 1;
        match self.take(r) {
            Ok(()) => self.out.report.used += 1,
            Err(Not::Read(why)) => *self.out.report.unreadable.entry(why).or_default() += 1,
            Err(Not::Used(why)) => *self.out.report.not_used.entry(why).or_default() += 1,
        }
        if self.out.set.len() > self.set.max_marks {
            return Err(Useless::TooManyMarks);
        }
        Ok(())
    }

    fn unreadable(&mut self, why: &'static str) {
        self.out.report.entries += 1;
        *self.out.report.unreadable.entry(why).or_default() += 1;
    }

    fn take(&mut self, r: Row) -> Result<(), Not> {
        let raw = r.value.trim();
        if raw.len() > self.set.max_line {
            return Err(Not::Read("too_long"));
        }
        let (first, last) = (seconds(r.first)?, seconds(r.last)?);
        let confidence = match r.confidence.and_then(known) {
            Some(c) => {
                let c = c.parse::<u8>().ok().filter(|c| *c <= 100);
                Some(c.ok_or(Not::Read("confidence"))?)
            }
            None => None,
        };
        let bad_at = if self.format.current() || r.online {
            self.as_of
        } else {
            // Nothing can be known of the time after the list was fetched.
            last.max(first).unwrap_or(self.as_of).min(self.as_of)
        };
        let until = |days: u32| match days {
            0 => NEVER,
            d => bad_at.saturating_add(d.saturating_mul(DAY)),
        };
        let facts = |days| Facts {
            until: until(days),
            since: first.unwrap_or(0),
            what: 0,
            confidence,
            sure: confidence.is_none_or(|c| c >= self.set.min_confidence),
            compromised: r.compromised,
            under: false,
        };
        let value = name::refang(raw);
        let changed = matches!(value, Cow::Owned(_));
        let v: &str = &value;
        let set = self.set;
        let mut add: Vec<(Space, Cow<[u8]>, Facts)> = Vec::with_capacity(2);
        let hash = |sizes: &[usize]| {
            let h = mark::hex(v).filter(|h| sizes.contains(&h.len()));
            h.ok_or(Not::Read("hash"))
        };
        let kind = match self.format {
            Format::ThreatfoxCsv | Format::ThreatfoxJson => r.kind.unwrap_or(""),
            Format::UrlhausCsv | Format::Urls => "url",
            Format::FeodoCsv | Format::SslblAddressCsv | Format::Addresses => "ip:port",
            Format::SslblCertificateCsv => "certificate",
            Format::SslblJa3Csv => "ja3",
        };
        match kind {
            "ip:port" => {
                let bad = Not::Read("address");
                let Some((Host::Address(a), port)) = host_port(v) else {
                    return Err(bad);
                };
                let port = match r.port {
                    Some(p) => Some(mark::number(p.trim()).ok_or(Not::Read("port"))?),
                    None => port,
                };
                if port == Some(0) {
                    return Err(Not::Read("port"));
                }
                self.outside(a)?;
                let f = facts(set.address_days);
                let (space, alone) = match port {
                    Some(_) => (Space::AddressPort, Space::PortOfAddress),
                    None => (Space::Address, Space::Address),
                };
                let (k, n) = address(a, port);
                add.push((space, k[..n].to_vec().into(), f));
                if space != alone {
                    let (k, n) = address(a, None);
                    add.push((alone, k[..n].to_vec().into(), f));
                }
            }
            "domain" => {
                let n = name::domain(v).ok_or(Not::Read("name"))?;
                self.never.name(&n).map_or(Ok(()), |w| Err(Not::Used(w)))?;
                let n = n.into_owned().into_bytes();
                add.push((Space::Domain, n.into(), facts(set.domain_days)));
            }
            "url" => {
                let l = Link::parse(v).ok_or(Not::Read("url"))?;
                let f = facts(set.url_days);
                // Of a link over TLS only the host is ever seen.
                if !l.tls {
                    add.push((Space::Url, l.key().into_bytes().into(), f));
                }
                match l.host {
                    Host::Name(n) => {
                        self.never.name(&n).map_or(Ok(()), |w| Err(Not::Used(w)))?;
                        add.push((Space::UrlName, n.into_bytes().into(), f));
                    }
                    Host::Address(a) => {
                        self.outside(a)?;
                        // An address goes to somebody else sooner than a link.
                        let days = match set.url_days {
                            0 => set.address_days,
                            d => d.min(set.address_days),
                        };
                        let f = facts(days);
                        let (k, n) = address(a, Some(l.port));
                        add.push((Space::UrlAddress, k[..n].to_vec().into(), f));
                    }
                }
            }
            "certificate" => {
                add.push((
                    Space::Certificate,
                    hash(&[20])?.into(),
                    facts(set.hash_days),
                ));
            }
            "ja3" => add.push((Space::Ja3, hash(&[16])?.into(), facts(set.hash_days))),
            "md5_hash" => add.push((Space::File, hash(&[16])?.into(), facts(set.hash_days))),
            "sha1_hash" => add.push((Space::File, hash(&[20])?.into(), facts(set.hash_days))),
            "sha256_hash" => add.push((Space::File, hash(&[32])?.into(), facts(set.hash_days))),
            _ => return Err(Not::Used("other_kind")),
        }
        let what = self.name(r.what);
        self.out.report.refanged += u64::from(changed);
        for (space, key, f) in add {
            if !self.out.set.add(space, &key, Facts { what, ..f }) {
                self.out.report.repeated += 1;
            }
        }
        Ok(())
    }

    fn outside(&self, a: IpAddr) -> Result<(), Not> {
        self.never.address(a).map_or(Ok(()), |w| Err(Not::Used(w)))
    }

    fn name(&mut self, s: &str) -> u32 {
        let Some(s) = known(s) else { return 0 };
        let s = clean(s, NAME);
        if let Some(n) = self.known.get(s.as_str()) {
            return *n;
        }
        if self.out.names.len() >= NAMES {
            self.out.report.names_over += 1;
            return 0;
        }
        let n = self.out.names.len() as u32;
        self.out.names.push(s.clone().into());
        self.known.insert(s.into(), n);
        n
    }

    /// Goes through the lines of a list that is not JSON.
    fn lines(&mut self, b: &[u8]) -> Result<(), Useless> {
        let names = self.format.columns();
        let mut columns: Option<Columns<usize>> = None;
        let mut heading = false;
        let whole = b.ends_with(b"\n");
        let mut lines = b.split(|c| *c == b'\n').peekable();
        while let Some(l) = lines.next() {
            let l = l.strip_suffix(b"\r").unwrap_or(l);
            let last = lines.peek().is_none();
            if l.iter().all(|c| *c == b' ') {
                continue;
            }
            // A line that was cut can still look like an entry, and be another one.
            if last && !whole {
                self.unreadable("cut");
                continue;
            }
            if l.len() > self.set.max_line {
                self.unreadable("too_long");
                continue;
            }
            let Ok(l) = std::str::from_utf8(l) else {
                self.unreadable("not_utf8");
                continue;
            };
            let l = l.trim_start_matches('\u{feff}');
            if let Some(c) = l.strip_prefix('#') {
                heading = true;
                if let (Some(n), None) = (&names, &columns) {
                    columns = split(c.trim()).and_then(|f| n.find(&f));
                }
                continue;
            }
            if l.chars().any(|c| c.is_control() && c != '\t') {
                self.unreadable("control_character");
                continue;
            }
            let Some(names) = &names else {
                self.row(Row {
                    value: l,
                    ..Row::default()
                })?;
                continue;
            };
            let Some(f) = split(l) else {
                self.unreadable("columns");
                continue;
            };
            let Some(c) = &columns else {
                // Some lists have the heading as their first line. Without one
                // nobody knows what the columns are.
                columns = Some(names.find(&f).ok_or(Useless::Format)?);
                heading = true;
                continue;
            };
            let get = |i: usize| f.get(i).map(|x| &**x);
            let may = |i: Option<usize>| i.and_then(get);
            let all = [c.kind, c.port, c.first, c.last, c.confidence, c.compromised];
            let most = all.into_iter().flatten().chain([c.value]).max();
            if most >= Some(f.len()) {
                self.unreadable("columns");
                continue;
            }
            self.row(Row {
                value: get(c.value).unwrap_or(""),
                kind: may(c.kind),
                port: may(c.port),
                first: may(c.first),
                last: may(c.last),
                online: may(c.status) == Some("online"),
                what: may(c.what).unwrap_or(""),
                confidence: may(c.confidence),
                compromised: may(c.compromised).is_some_and(yes),
            })?;
        }
        // An empty list says at least what it is.
        let empty = self.out.report.entries == 0;
        if empty && (!heading || names.is_some() && columns.is_none()) {
            return Err(Useless::Format);
        }
        Ok(())
    }
}

fn yes(s: &str) -> bool {
    s == "1" || s.eq_ignore_ascii_case("true") || s.eq_ignore_ascii_case("yes")
}

/// The fields of a line of CSV, with or without quotes, also with a space after
/// the comma. `None` if the quotes do not match.
fn split(l: &str) -> Option<Vec<Cow<'_, str>>> {
    let mut out = Vec::with_capacity(16);
    let mut rest = l;
    loop {
        if out.len() == COLUMNS {
            return None;
        }
        rest = rest.trim_start();
        let Some(q) = rest.strip_prefix('"') else {
            let (f, after) = match rest.split_once(',') {
                Some((f, r)) => (f, Some(r)),
                None => (rest, None),
            };
            if f.contains('"') {
                return None;
            }
            out.push(f.trim_end().into());
            match after {
                Some(r) => rest = r,
                None => return Some(out),
            }
            continue;
        };
        // To the quote that is not doubled.
        let b = q.as_bytes();
        let (mut i, mut doubled) = (0, false);
        loop {
            i += q.get(i..)?.find('"')?;
            if b.get(i + 1) != Some(&b'"') {
                break;
            }
            doubled = true;
            i += 2;
        }
        out.push(if doubled {
            q[..i].replace("\"\"", "\"").into()
        } else {
            q[..i].into()
        });
        let after = q[i + 1..].trim_start();
        if after.is_empty() {
            return Some(out);
        }
        rest = after.strip_prefix(',')?;
    }
}

/// `{"query_status": "ok", "data": [{..}, ..]}`, read entry by entry.
struct Answer<'a, 'b> {
    to: &'a mut Reader<'b>,
    useless: &'a mut Option<Useless>,
}

impl<'de> Visitor<'de> for Answer<'_, '_> {
    type Value = bool;

    fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("an answer of ThreatFox")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut m: A) -> Result<bool, A::Error> {
        let (mut ok, mut data) = (false, false);
        while let Some(k) = m.next_key_seed(Short(self.to.set.max_line))? {
            match k.text().unwrap_or("") {
                "query_status" => {
                    let s = m.next_value_seed(Short(self.to.set.max_line))?;
                    ok = s.text() == Some("ok");
                }
                "data" if !data => {
                    data = true;
                    m.next_value_seed(Items {
                        to: &mut *self.to,
                        useless: &mut *self.useless,
                    })?;
                }
                _ => drop(m.next_value::<IgnoredAny>()?),
            }
        }
        Ok(ok && data)
    }
}

struct Items<'a, 'b> {
    to: &'a mut Reader<'b>,
    useless: &'a mut Option<Useless>,
}

impl<'de> DeserializeSeed<'de> for Items<'_, '_> {
    type Value = ();

    fn deserialize<D: serde::Deserializer<'de>>(self, d: D) -> Result<(), D::Error> {
        d.deserialize_seq(self)
    }
}

impl<'de> Visitor<'de> for Items<'_, '_> {
    type Value = ();

    fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("a list of entries")
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut s: A) -> Result<(), A::Error> {
        while let Some(i) = s.next_element_seed(Item(self.to.set.max_line))? {
            let Some(f) = i else {
                self.to.unreadable("columns");
                continue;
            };
            if f.iter().any(|f| matches!(f, Field::Long)) {
                self.to.unreadable("too_long");
                continue;
            }
            let [value, kind, first, last, what, confidence, compromised] = &f;
            let (Field::Text(value), Field::Text(kind)) = (value, kind) else {
                self.to.unreadable("columns");
                continue;
            };
            if value.chars().any(char::is_control) {
                self.to.unreadable("control_character");
                continue;
            }
            let done = self.to.row(Row {
                value,
                kind: Some(kind),
                first: first.text(),
                last: last.text(),
                what: what.text().unwrap_or(""),
                confidence: confidence.text(),
                compromised: compromised.text().is_some_and(yes),
                ..Row::default()
            });
            if let Err(u) = done {
                *self.useless = Some(u);
                return Err(serde::de::Error::custom("too many"));
            }
        }
        Ok(())
    }
}

/// The fields of an entry that are needed, in the order of [`Field`]s in [`Item`].
const FIELDS: [&str; 7] = [
    "ioc",
    "ioc_type",
    "first_seen",
    "last_seen",
    "malware_printable",
    "confidence_level",
    "is_compromised",
];

/// One value of an entry. Only text, numbers and yes or no are kept, all as text.
#[derive(Default)]
enum Field<'de> {
    #[default]
    None,
    Text(Cow<'de, str>),
    /// Longer than it may be.
    Long,
    /// A list or an object, which was skipped.
    Other,
}

impl Field<'_> {
    fn text(&self) -> Option<&str> {
        match self {
            Field::Text(s) => Some(s),
            _ => None,
        }
    }
}

/// Reads a [`Field`] of at most this many bytes, and builds nothing larger.
struct Short(usize);

/// Reads an entry with fields of at most this many bytes. `None` if it is no object.
struct Item(usize);

impl<'de> DeserializeSeed<'de> for Short {
    type Value = Field<'de>;

    fn deserialize<D: serde::Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
        d.deserialize_any(self)
    }
}

impl<'de> DeserializeSeed<'de> for Item {
    type Value = Option<[Field<'de>; 7]>;

    fn deserialize<D: serde::Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
        d.deserialize_any(self)
    }
}

/// Goes past the rest of a list or an object without keeping any of it.
fn skip_list<'de, A: SeqAccess<'de>>(mut s: A) -> Result<(), A::Error> {
    while s.next_element::<IgnoredAny>()?.is_some() {}
    Ok(())
}

impl<'de> Visitor<'de> for Short {
    type Value = Field<'de>;

    fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("a value")
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(Field::None)
    }

    fn visit_bool<E>(self, b: bool) -> Result<Self::Value, E> {
        Ok(Field::Text(b.to_string().into()))
    }

    fn visit_u64<E>(self, n: u64) -> Result<Self::Value, E> {
        Ok(Field::Text(n.to_string().into()))
    }

    fn visit_i64<E>(self, n: i64) -> Result<Self::Value, E> {
        Ok(Field::Text(n.to_string().into()))
    }

    fn visit_f64<E>(self, n: f64) -> Result<Self::Value, E> {
        Ok(Field::Text(n.to_string().into()))
    }

    fn visit_borrowed_str<E>(self, s: &'de str) -> Result<Self::Value, E> {
        Ok(if s.len() > self.0 {
            Field::Long
        } else {
            Field::Text(s.into())
        })
    }

    fn visit_str<E>(self, s: &str) -> Result<Self::Value, E> {
        Ok(if s.len() > self.0 {
            Field::Long
        } else {
            Field::Text(s.to_string().into())
        })
    }

    fn visit_seq<A: SeqAccess<'de>>(self, s: A) -> Result<Self::Value, A::Error> {
        skip_list(s).map(|()| Field::Other)
    }

    fn visit_map<A: MapAccess<'de>>(self, mut m: A) -> Result<Self::Value, A::Error> {
        while m.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
        Ok(Field::Other)
    }
}

impl<'de> Visitor<'de> for Item {
    type Value = Option<[Field<'de>; 7]>;

    fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("an entry")
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(None)
    }

    fn visit_bool<E>(self, _: bool) -> Result<Self::Value, E> {
        Ok(None)
    }

    fn visit_u64<E>(self, _: u64) -> Result<Self::Value, E> {
        Ok(None)
    }

    fn visit_i64<E>(self, _: i64) -> Result<Self::Value, E> {
        Ok(None)
    }

    fn visit_f64<E>(self, _: f64) -> Result<Self::Value, E> {
        Ok(None)
    }

    fn visit_str<E>(self, _: &str) -> Result<Self::Value, E> {
        Ok(None)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, s: A) -> Result<Self::Value, A::Error> {
        skip_list(s).map(|()| None)
    }

    fn visit_map<A: MapAccess<'de>>(self, mut m: A) -> Result<Self::Value, A::Error> {
        let mut out: [Field; 7] = Default::default();
        while let Some(k) = m.next_key_seed(Short(self.0))? {
            let at = FIELDS.iter().position(|f| k.text() == Some(f));
            match at {
                Some(i) => out[i] = m.next_value_seed(Short(self.0))?,
                None => drop(m.next_value::<IgnoredAny>()?),
            }
        }
        Ok(Some(out))
    }
}

/// Reads a whole list, fetched at `as_of` (seconds since 1970).
pub fn parse(
    b: &[u8],
    format: Format,
    as_of: u32,
    set: &Settings,
    never: &Never,
) -> Result<Parsed, Useless> {
    let mut r = Reader {
        set,
        never,
        format,
        as_of,
        out: Parsed {
            set: Set::default(),
            report: Report::default(),
            names: vec!["".into()],
        },
        known: HashMap::new(),
    };
    if format == Format::ThreatfoxJson {
        let mut useless = None;
        let mut d = serde_json::Deserializer::from_slice(b);
        let to = Answer {
            to: &mut r,
            useless: &mut useless,
        };
        let ok =
            serde::Deserializer::deserialize_map(&mut d, to).and_then(|ok| d.end().map(|()| ok));
        if !matches!(ok, Ok(true)) {
            return Err(useless.unwrap_or(Useless::Format));
        }
    } else {
        r.lines(b)?;
    }
    r.out.set.done();
    r.out.report.marks = r.out.set.len();
    Ok(r.out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fields() {
        let s = |l| split(l).map(|f| f.join("|"));
        for (l, want) in [
            (r#""a", "b,c" ,d,"#, Some("a|b,c|d|")),
            (r#""a""b","""""#, Some(r#"a"b|""#)),
            ("", Some("")),
            ("a, é ,b", Some("a|é|b")),
            (r#""a"#, None),
            (r#""a"b,c"#, None),
            (r#"a"b,c"#, None),
            (r#""a"""#, None),
        ] {
            assert_eq!(s(l).as_deref(), want, "{l}");
        }
        assert!(split(&",".repeat(COLUMNS - 1)).is_some());
        assert!(split(&",".repeat(COLUMNS)).is_none());
    }
}
