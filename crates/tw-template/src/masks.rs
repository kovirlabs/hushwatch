//! The mask list: the word tables, the limits, and the typed masks.
//!
//! **Any change here or in `scan.rs` that alters a template needs a new
//! [`MASK_VERSION`]**, and a new line in `tests/data/mask-versions.txt`.
//! `tests/mask_version.rs` fails until both are done.
//!
//! Every function works on bytes and looks at a bounded number of them, or
//! consumes what it looked at, so the whole scan stays linear. Bytes of
//! characters outside ASCII count as letters. Unicode tables are avoided on
//! purpose: they change between Rust versions, and template numbers must not.

/// Version of the mask list. It goes into every template number.
pub const MASK_VERSION: u32 = 1;

/// Longer messages are cut to at most this many bytes.
pub const MAX_MESSAGE_BYTES: usize = 8192;

/// A cut goes back to the last space within this many bytes, so that it
/// does not leave half a word.
pub(crate) const CUT_WINDOW: usize = 256;

/// At most this many different decoded names are looked for, longest first.
pub const MAX_NAMES: usize = 16;

/// Decoded names outside these lengths (in bytes) are not looked for.
pub const MIN_NAME_BYTES: usize = 3;
pub const MAX_NAME_BYTES: usize = 256;

/// Longest key of a `key=value` pair or JSON member.
pub(crate) const MAX_KEY: usize = 64;

/// Longest number that is kept as a code.
pub(crate) const MAX_CODE_DIGITS: usize = 7;

/// Longest digit run kept when it directly follows a letter (`eth0`).
pub(crate) const MAX_SUFFIX_DIGITS: usize = 3;

/// A CEF header must start within this many bytes, and end within
/// `MAX_CEF_HEADER` bytes of its start.
pub(crate) const MAX_CEF_START: usize = 128;
pub(crate) const MAX_CEF_HEADER: usize = 1024;

/// At most this many outcome words are kept from one masked value.
pub(crate) const MAX_OUTCOMES: usize = 3;

/// What a decoded name stands for. The order is the priority when two
/// fields have the same value.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Role {
    User,
    Host,
    Device,
}

impl Role {
    pub(crate) fn mark(self) -> &'static [u8] {
        match self {
            Role::User => b"<user>",
            Role::Host => b"<host>",
            Role::Device => b"<device>",
        }
    }
}

/// Fields and keys that hold a name somebody chose. As a decoded field, the
/// value is looked for in the message; as a key in the message, its value is
/// always masked. Names are compared by [`normalise`].
pub(crate) const NAME_KEYS: &[(&str, Role)] = &[
    ("account", Role::User),
    ("accountname", Role::User),
    ("acct", Role::User),
    ("admin", Role::User),
    ("dstuser", Role::User),
    ("duser", Role::User),
    ("login", Role::User),
    ("loginname", Role::User),
    ("logname", Role::User),
    ("ruser", Role::User),
    ("srcuser", Role::User),
    ("subjectusername", Role::User),
    ("suser", Role::User),
    ("targetusername", Role::User),
    ("user", Role::User),
    ("userid", Role::User),
    ("username", Role::User),
    ("agentname", Role::Host),
    ("clienthostname", Role::Host),
    ("computer", Role::Host),
    ("computername", Role::Host),
    ("dhost", Role::Host),
    ("domain", Role::Host),
    ("dstclienthostname", Role::Host),
    ("dsthost", Role::Host),
    ("fqdn", Role::Host),
    ("host", Role::Host),
    ("hostname", Role::Host),
    ("query", Role::Host),
    ("rhost", Role::Host),
    ("rrname", Role::Host),
    ("servername", Role::Host),
    ("shost", Role::Host),
    ("srcclienthostname", Role::Host),
    ("srchost", Role::Host),
    ("systemname", Role::Host),
    ("workstation", Role::Host),
    ("workstationname", Role::Host),
    ("alias", Role::Device),
    ("client", Role::Device),
    ("clientalias", Role::Device),
    ("clientname", Role::Device),
    ("connectedtodevicename", Role::Device),
    ("copiedfromdevicename", Role::Device),
    ("device", Role::Device),
    ("devicename", Role::Device),
    ("dstclientalias", Role::Device),
    ("lastconnectedtodevicename", Role::Device),
    ("networkname", Role::Device),
    ("priormeshparentdevicename", Role::Device),
    ("srcclient", Role::Device),
    ("srcclientalias", Role::Device),
    ("ssid", Role::Device),
    ("wifiname", Role::Device),
];

/// Keys whose value says what happened. The value stays in the template; it
/// is read like message text.
pub(crate) const KEPT_KEYS: &[&str] = &[
    "accessmethod",
    "act",
    "action",
    "alert",
    "app",
    "authmethod",
    "cat",
    "category",
    "class",
    "code",
    "desc",
    "description",
    "dir",
    "direction",
    "disposition",
    "error",
    "event",
    "eventcode",
    "eventid",
    "eventname",
    "eventtype",
    "exitcode",
    "facility",
    "failurereason",
    "ipssignature",
    "level",
    "logontype",
    "logtype",
    "message",
    "method",
    "msg",
    "op",
    "opcode",
    "operation",
    "outcome",
    "priority",
    "proto",
    "protocol",
    "qtype",
    "qtypename",
    "rcode",
    "rcodename",
    "reason",
    "res",
    "result",
    "risk",
    "rule",
    "ruleid",
    "service",
    "severity",
    "signature",
    "signatureid",
    "state",
    "status",
    "subcategory",
    "substatus",
    "type",
    "verdict",
];

/// A whole number directly after one of these words is a code and stays.
pub(crate) const CODE_WORDS: &[&str] = &[
    "code",
    "errno",
    "error",
    "eventcode",
    "eventid",
    "exit",
    "exitcode",
    "exitstatus",
    "level",
    "logontype",
    "opcode",
    "proto",
    "protocol",
    "qtype",
    "rcode",
    "resultcode",
    "rule",
    "ruleid",
    "severity",
    "signal",
    "signatureid",
    "status",
    "statuscode",
    "substatus",
    "type",
];

/// `<word> ID <number>` is a code when `<word>` is one of these.
pub(crate) const CODE_ID_WORDS: &[&str] = &["event", "rule", "signature"];

/// Words that say how something ended. They are never replaced as a name,
/// and they survive when the value they stand in is masked.
pub(crate) const OUTCOME_WORDS: &[&str] = &[
    "abort",
    "aborted",
    "accept",
    "accepted",
    "added",
    "allow",
    "allowed",
    "authenticated",
    "block",
    "blocked",
    "changed",
    "clean",
    "close",
    "closed",
    "completed",
    "connected",
    "created",
    "critical",
    "deleted",
    "denied",
    "deny",
    "detected",
    "disabled",
    "disconnected",
    "down",
    "drop",
    "dropped",
    "enabled",
    "error",
    "expired",
    "fail",
    "failed",
    "failure",
    "false",
    "forbidden",
    "granted",
    "infected",
    "invalid",
    "joined",
    "left",
    "lock",
    "locked",
    "no",
    "none",
    "null",
    "off",
    "offline",
    "ok",
    "on",
    "online",
    "open",
    "opened",
    "pass",
    "passed",
    "permit",
    "permitted",
    "quarantined",
    "refused",
    "reject",
    "rejected",
    "removed",
    "restored",
    "revoked",
    "started",
    "stopped",
    "success",
    "successful",
    "successfully",
    "succeeded",
    "timeout",
    "true",
    "unauthorized",
    "unlocked",
    "up",
    "valid",
    "warning",
    "yes",
];

/// Common words of log messages. A decoded name equal to one of them is
/// left alone, because it would be replaced in the wrong places.
pub(crate) const COMMON_WORDS: &[&str] = &[
    "access",
    "account",
    "address",
    "and",
    "authentication",
    "client",
    "connection",
    "device",
    "event",
    "for",
    "from",
    "has",
    "host",
    "key",
    "login",
    "logon",
    "logout",
    "message",
    "name",
    "not",
    "password",
    "port",
    "publickey",
    "server",
    "service",
    "session",
    "system",
    "the",
    "unknown",
    "user",
    "was",
    "with",
];

/// Request methods of HTTP (RFC 9110, RFC 5789).
pub(crate) const HTTP_METHODS: &[&[u8]] = &[
    b"GET", b"HEAD", b"POST", b"PUT", b"DELETE", b"CONNECT", b"OPTIONS", b"TRACE", b"PATCH",
];

const MONTHS: &[&[u8; 3]] = &[
    b"Jan", b"Feb", b"Mar", b"Apr", b"May", b"Jun", b"Jul", b"Aug", b"Sep", b"Oct", b"Nov", b"Dec",
];
const DAYS: &[&[u8; 3]] = &[b"Mon", b"Tue", b"Wed", b"Thu", b"Fri", b"Sat", b"Sun"];
const HASH_LABELS: &[&[u8]] = &[b"SHA256:", b"SHA512:", b"SHA384:", b"SHA1:"];

/// Every table and limit as text, for the version test.
pub(crate) fn tables() -> String {
    format!(
        "{:?}",
        (
            (NAME_KEYS, KEPT_KEYS, CODE_WORDS, CODE_ID_WORDS),
            (OUTCOME_WORDS, COMMON_WORDS, HTTP_METHODS),
            (MONTHS, DAYS, HASH_LABELS),
            (MAX_MESSAGE_BYTES, CUT_WINDOW, MAX_NAMES),
            (MIN_NAME_BYTES, MAX_NAME_BYTES, MAX_KEY),
            (MAX_CODE_DIGITS, MAX_SUFFIX_DIGITS, MAX_OUTCOMES),
            (MAX_CEF_START, MAX_CEF_HEADER),
        )
    )
}

/// A letter, including every byte of a character outside ASCII.
pub(crate) fn is_letter(b: u8) -> bool {
    b.is_ascii_alphabetic() || b >= 0x80
}

/// A letter or digit.
pub(crate) fn is_alnum(b: u8) -> bool {
    is_letter(b) || b.is_ascii_digit()
}

/// A byte that belongs to a word.
pub(crate) fn is_word(b: u8) -> bool {
    is_alnum(b) || b == b'_'
}

pub(crate) fn is_space(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c)
}

/// End of the run of bytes from `i` for which `f` holds.
pub(crate) fn run(b: &[u8], i: usize, f: impl Fn(u8) -> bool) -> usize {
    b[i..]
        .iter()
        .position(|&c| !f(c))
        .map_or(b.len(), |n| i + n)
}

/// Lower case, without punctuation and without the prefix `unifi`.
pub(crate) fn normalise(key: &[u8]) -> String {
    let s: String = key
        .iter()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| char::from(c.to_ascii_lowercase()))
        .collect();
    match s.strip_prefix("unifi") {
        Some(rest) if !rest.is_empty() => rest.to_string(),
        _ => s,
    }
}

/// Whether `word` is in the list, ignoring ASCII case.
pub(crate) fn listed(list: &[&str], word: &[u8]) -> bool {
    list.iter().any(|w| w.as_bytes().eq_ignore_ascii_case(word))
}

/// The role of a field or key: by its whole name (`agent.name`), then by
/// its last part (`win.eventdata.targetUserName`).
pub(crate) fn name_role(key: &[u8]) -> Option<Role> {
    let find = |k: &[u8]| {
        let k = normalise(k);
        NAME_KEYS.iter().find(|(n, _)| *n == k).map(|(_, r)| *r)
    };
    find(key).or_else(|| find(last_part(key)))
}

pub(crate) fn last_part(key: &[u8]) -> &[u8] {
    key.rsplit(|&c| c == b'.').next().unwrap_or(key)
}

/// What a typed mask found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Mark {
    Uuid,
    Mac,
    Sid,
    Ip,
    Hash,
    Hex,
}

impl Mark {
    pub(crate) fn text(self) -> &'static [u8] {
        match self {
            Mark::Uuid => b"<uuid>",
            Mark::Mac => b"<mac>",
            Mark::Sid => b"<sid>",
            Mark::Ip => b"<ip>",
            Mark::Hash => b"<hash>",
            Mark::Hex => b"<hex>",
        }
    }
}

/// The typed masks after time and names, in their order. `i` must not
/// follow a letter or digit. Returns the end of what was found.
pub(crate) fn typed(b: &[u8], i: usize) -> Option<(usize, Mark)> {
    let c = *b.get(i)?;
    if !(c.is_ascii_alphanumeric() || c == b':') {
        return None;
    }
    if let Some(e) = uuid(b, i) {
        return Some((e, Mark::Uuid));
    }
    if let Some(found) = hex_pairs(b, i) {
        return Some(found);
    }
    if let Some(e) = sid(b, i) {
        return Some((e, Mark::Sid));
    }
    if let Some(e) = ipv6(b, i).or_else(|| ipv4(b, i)) {
        return Some((e, Mark::Ip));
    }
    if let Some(e) = labelled_hash(b, i) {
        return Some((e, Mark::Hash));
    }
    hex(b, i).map(|e| (e, Mark::Hex))
}

/// No letter, digit or underscore at `e`.
fn ends(b: &[u8], e: usize) -> bool {
    b.get(e).is_none_or(|&c| !is_word(c))
}

fn all_hex(b: &[u8], from: usize, len: usize) -> bool {
    b.get(from..from + len)
        .is_some_and(|s| s.iter().all(u8::is_ascii_hexdigit))
}

/// 8-4-4-4-12 hex digits.
fn uuid(b: &[u8], i: usize) -> Option<usize> {
    let mut p = i;
    for (n, len) in [8, 4, 4, 4, 12].into_iter().enumerate() {
        if n > 0 {
            if b.get(p) != Some(&b'-') {
                return None;
            }
            p += 1;
        }
        if !all_hex(b, p, len) {
            return None;
        }
        p += len;
    }
    ends(b, p).then_some(p)
}

/// Pairs of hex digits with `:` or `-` between them, or the `aabb.ccdd.eeff`
/// form. 6 to 14 pairs are hardware addresses (14 is the MAC field of a
/// Linux firewall line), more are a fingerprint.
fn hex_pairs(b: &[u8], i: usize) -> Option<(usize, Mark)> {
    if all_hex(b, i, 4)
        && b.get(i + 4) == Some(&b'.')
        && all_hex(b, i + 5, 4)
        && b.get(i + 9) == Some(&b'.')
        && all_hex(b, i + 10, 4)
        && ends(b, i + 14)
        // Three groups of digits only are more likely a version or number.
        && b[i..i + 14].iter().any(u8::is_ascii_alphabetic)
    {
        return Some((i + 14, Mark::Mac));
    }
    let sep = *b.get(i + 2)?;
    if !matches!(sep, b':' | b'-') || !all_hex(b, i, 2) {
        return None;
    }
    let (mut p, mut pairs) = (i + 2, 1usize);
    while b.get(p) == Some(&sep) && all_hex(b, p + 1, 2) && ends(b, p + 3) {
        p += 3;
        pairs += 1;
    }
    match pairs {
        0..=5 => None,
        6..=14 => Some((p, Mark::Mac)),
        _ => Some((p, Mark::Hex)),
    }
}

/// A Windows security identifier, `S-1-5-21-...`.
fn sid(b: &[u8], i: usize) -> Option<usize> {
    if !b[i..].starts_with(b"S-1-") {
        return None;
    }
    let (mut p, mut parts) = (i + 3, 0);
    while parts < 16 && b.get(p) == Some(&b'-') {
        let e = run(b, p + 1, |c| c.is_ascii_digit());
        if e == p + 1 {
            break;
        }
        p = e;
        parts += 1;
    }
    (parts >= 1 && ends(b, p)).then_some(p)
}

fn ipv4(b: &[u8], i: usize) -> Option<usize> {
    let mut p = i;
    for n in 0..4 {
        if n > 0 {
            if b.get(p) != Some(&b'.') {
                return None;
            }
            p += 1;
        }
        let digits = b[p.min(b.len())..]
            .iter()
            .take(4)
            .take_while(|c| c.is_ascii_digit())
            .count();
        if !(1..=3).contains(&digits) {
            return None;
        }
        let value = b[p..p + digits]
            .iter()
            .fold(0u16, |v, c| v * 10 + u16::from(c - b'0'));
        if value > 255 {
            return None;
        }
        p += digits;
    }
    let more = b.get(p) == Some(&b'.') && b.get(p + 1).is_some_and(u8::is_ascii_digit);
    (ends(b, p) && !more).then_some(p)
}

/// An IPv6 address in any form the standard library reads, with a zone.
/// At least one decimal digit is required, so that `dead::beef` in program
/// text is left alone.
fn ipv6(b: &[u8], i: usize) -> Option<usize> {
    const LONGEST: usize = 45;
    let window = &b[i..b.len().min(i + LONGEST + 2)];
    // Cheap rejection of ordinary words.
    if !window.iter().take(5).any(|&c| c == b':') {
        return None;
    }
    let len = window
        .iter()
        .take_while(|c| c.is_ascii_hexdigit() || matches!(c, b':' | b'.'))
        .count();
    // A sentence may put one mark straight after the address.
    let last_is_mark = len > 0 && matches!(b[i + len - 1], b':' | b'.');
    for l in [Some(len), last_is_mark.then(|| len - 1)]
        .into_iter()
        .flatten()
    {
        let text = std::str::from_utf8(&b[i..i + l]).ok()?;
        if text.bytes().any(|c| c.is_ascii_digit())
            && text.bytes().filter(|&c| c == b':').count() >= 2
            && ends(b, i + l)
            && text.parse::<std::net::Ipv6Addr>().is_ok()
        {
            let mut e = i + l;
            if b.get(e) == Some(&b'%') {
                let zone = b[e + 1..]
                    .iter()
                    .take(16)
                    .take_while(|&&c| is_word(c))
                    .count();
                if zone > 0 && ends(b, e + 1 + zone) {
                    e += 1 + zone;
                }
            }
            return Some(e);
        }
    }
    None
}

/// `SHA256:` and similar labels followed by at least 16 base64 characters.
fn labelled_hash(b: &[u8], i: usize) -> Option<usize> {
    let label = HASH_LABELS.iter().find(|l| b[i..].starts_with(l))?;
    let from = i + label.len();
    let e = run(b, from, |c| {
        c.is_ascii_alphanumeric() || matches!(c, b'+' | b'/' | b'=' | b'-' | b'_')
    });
    (e - from >= 16).then_some(e)
}

/// `0x` and hex digits; or a whole run of hex digits with a letter in it,
/// at least 8 long with a digit too (`deadbeef` is a word), or at least 16.
fn hex(b: &[u8], i: usize) -> Option<usize> {
    if b[i] == b'0' && matches!(b.get(i + 1), Some(b'x' | b'X')) {
        let e = run(b, i + 2, |c| c.is_ascii_hexdigit());
        return (e > i + 2 && ends(b, e)).then_some(e);
    }
    let e = run(b, i, |c| c.is_ascii_hexdigit());
    let s = &b[i..e];
    let letter = s.iter().any(u8::is_ascii_alphabetic);
    let digit = s.iter().any(u8::is_ascii_digit);
    (ends(b, e) && letter && ((s.len() >= 8 && digit) || s.len() >= 16)).then_some(e)
}

/// A number of `min..=max` digits with a value in the range, and its end.
fn num(b: &[u8], i: usize, min: usize, max: usize, lo: u32, hi: u32) -> Option<usize> {
    let s = b.get(i..)?;
    let n = s
        .iter()
        .take(max + 1)
        .take_while(|c| c.is_ascii_digit())
        .count();
    if !(min..=max).contains(&n) {
        return None;
    }
    let v = s[..n]
        .iter()
        .fold(0u32, |v, c| v * 10 + u32::from(c - b'0'));
    (lo..=hi).contains(&v).then_some(i + n)
}

fn byte(b: &[u8], i: usize, set: &[u8]) -> Option<usize> {
    b.get(i).filter(|c| set.contains(c)).map(|_| i + 1)
}

fn one_of(b: &[u8], i: usize, list: &[&[u8; 3]]) -> Option<usize> {
    let w = b.get(i..i + 3)?;
    list.iter().any(|m| m.as_slice() == w).then_some(i + 3)
}

fn year(b: &[u8], i: usize) -> Option<usize> {
    num(b, i, 4, 4, 1900, 2199)
}

/// `HH:MM:SS`, a fraction, and ` AM`/` PM`.
fn clock(b: &[u8], i: usize) -> Option<usize> {
    let p = num(b, i, 1, 2, 0, 23)?;
    let p = num(b, byte(b, p, b":")?, 2, 2, 0, 59)?;
    let mut p = num(b, byte(b, p, b":")?, 2, 2, 0, 60)?;
    // More pairs: a hardware address, not a time.
    if b.get(p) == Some(&b':') && b.get(p + 1).is_some_and(u8::is_ascii_hexdigit) {
        return None;
    }
    if byte(b, p, b".,").is_some() {
        let e = run(b, p + 1, |c| c.is_ascii_digit());
        if e > p + 1 {
            p = e;
        }
    }
    if matches!(b.get(p..p + 3), Some(b" AM" | b" PM")) && ends(b, p + 3) {
        p += 3;
    }
    Some(p)
}

/// `Z`, `+01:00`, `+0100`, ` +0100`, ` UTC`, ` GMT`; or nothing.
fn zone(b: &[u8], i: usize) -> usize {
    if b.get(i) == Some(&b'Z') && ends(b, i + 1) {
        return i + 1;
    }
    if matches!(b.get(i..i + 4), Some(b" UTC" | b" GMT")) && ends(b, i + 4) {
        return i + 4;
    }
    let from = if b.get(i) == Some(&b' ') { i + 1 } else { i };
    let offset = || {
        let p = byte(b, from, b"+-")?;
        let p = num(b, p, 4, 4, 0, 1459).or_else(|| {
            let p = num(b, p, 2, 2, 0, 14)?;
            num(b, byte(b, p, b":")?, 2, 2, 0, 59)
        })?;
        ends(b, p).then_some(p)
    };
    offset().unwrap_or(i)
}

/// A time stamp: a date with or without a time of day, or `HH:MM:SS`.
pub(crate) fn time(b: &[u8], i: usize) -> Option<usize> {
    let c = *b.get(i)?;
    if c.is_ascii_digit() {
        numeric_date(b, i)
            .or_else(|| compact_date(b, i))
            .or_else(|| day_month_year(b, i))
            .or_else(|| clock(b, i).map(|e| zone(b, e)))
    } else if c.is_ascii_uppercase() {
        let after_day = one_of(b, i, DAYS).and_then(|p| {
            let p = byte(b, p, b",").unwrap_or(p);
            byte(b, p, b" ")
        });
        match after_day {
            Some(p) => month_day(b, p, true).or_else(|| day_month_year(b, p)),
            None => month_day(b, i, false),
        }
    } else {
        None
    }
}

/// `2026-12-04`, `2026/12/04`, `12/04/2026`, `04.12.2026`, then a time.
fn numeric_date(b: &[u8], i: usize) -> Option<usize> {
    let ymd = || {
        let p = year(b, i)?;
        let sep = *b.get(p).filter(|c| matches!(c, b'-' | b'/'))?;
        let p = num(b, p + 1, 2, 2, 1, 12)?;
        num(b, byte(b, p, &[sep])?, 2, 2, 1, 31)
    };
    let dmy = || {
        let p = num(b, i, 1, 2, 1, 31)?;
        let sep = *b.get(p).filter(|c| matches!(c, b'.' | b'/'))?;
        let p = num(b, p + 1, 1, 2, 1, 31)?;
        year(b, byte(b, p, &[sep])?)
    };
    let p = ymd().or_else(dmy)?;
    let with_clock = byte(b, p, b"T :")
        .and_then(|q| clock(b, q))
        .map(|e| zone(b, e));
    with_clock.or_else(|| ends(b, p).then_some(p))
}

/// `20261204T100000Z`.
fn compact_date(b: &[u8], i: usize) -> Option<usize> {
    let p = num(b, i, 8, 8, 19_000_101, 21_991_231)?;
    let p = num(b, byte(b, p, b"T")?, 6, 6, 0, 235_960)?;
    let e = zone(b, p);
    ends(b, e).then_some(e)
}

/// `04/Dec/2026:10:00:00 +0000`, `4 Dec 2026 10:00:00 +0000`.
fn day_month_year(b: &[u8], i: usize) -> Option<usize> {
    let p = num(b, i, 1, 2, 1, 31)?;
    let sep = *b.get(p).filter(|c| matches!(c, b'/' | b' ' | b'-'))?;
    let p = one_of(b, p + 1, MONTHS)?;
    let p = year(b, byte(b, p, &[sep])?)?;
    match byte(b, p, b": ").and_then(|q| clock(b, q)) {
        Some(e) => Some(zone(b, e)),
        None => ends(b, p).then_some(p),
    }
}

/// `Dec  4 10:00:00`, `Dec 4 2026 10:00:00`; with a weekday before it also
/// `Dec  4 10:00:00 2026`. Without one, a number after the time is a number.
fn month_day(b: &[u8], i: usize, weekday: bool) -> Option<usize> {
    let p = one_of(b, i, MONTHS)?;
    let p = byte(b, p, b" ")?;
    let p = byte(b, p, b" ").unwrap_or(p);
    let p = num(b, p, 1, 2, 1, 31)?;
    let p = byte(b, p, b",").unwrap_or(p);
    let p = byte(b, p, b" ")?;
    if let Some(y) = year(b, p) {
        let e = byte(b, y, b" ").and_then(|q| clock(b, q));
        return match e {
            Some(e) => Some(zone(b, e)),
            None => ends(b, y).then_some(y),
        };
    }
    let e = zone(b, clock(b, p)?);
    if !weekday {
        return Some(e);
    }
    let with_year = byte(b, e, b" ")
        .and_then(|q| year(b, q))
        .filter(|&y| ends(b, y));
    Some(with_year.unwrap_or(e))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn whole_time(s: &str) -> bool {
        time(s.as_bytes(), 0) == Some(s.len())
    }

    #[test]
    fn time_forms() {
        for s in [
            "2026-12-04",
            "2026-12-04T10:00:00",
            "2026-12-04T10:00:00Z",
            "2026-12-04 10:00:00.123456+01:00",
            "2026-12-04 10:00:00,123",
            "2026/12/04 10:00:00 UTC",
            "2026-12-04T10:00:00-0500",
            "20261204T100000Z",
            "12/04/2026 10:00:00 AM",
            "04.12.2026 10:00:00",
            "04/Dec/2026:10:00:00 +0000",
            "4 Dec 2026 10:00:00 +0000",
            "Fri, 04 Dec 2026 10:00:00 GMT",
            "Fri Dec  4 10:00:00 2026",
            "Dec  4 10:00:00",
            "Dec 14 10:00:00",
            "Dec 4 2026 10:00:00",
            "10:00:00",
            "9:05:07.5",
        ] {
            assert!(whole_time(s), "{s}: {:?}", time(s.as_bytes(), 0));
        }
        for s in [
            "10:00",
            "25:00:00",
            "2026-13-04",
            "Dec 4",
            "May be",
            "10:00:00:11:22:33",
            "1.2.3",
        ] {
            assert_eq!(time(s.as_bytes(), 0), None, "{s}");
        }
    }

    #[test]
    fn typed_forms() {
        for (s, m) in [
            ("550e8400-e29b-41d4-a716-446655440000", Mark::Uuid),
            ("02:00:5e:10:00:0a", Mark::Mac),
            ("02-00-5E-10-00-0A", Mark::Mac),
            ("0200.5e10.000a", Mark::Mac),
            ("10:00:00:11:22:33", Mark::Mac),
            ("02:00:00:00:00:01:02:00:00:00:00:02:08:00", Mark::Mac),
            ("00:11:22:33:44:55:66:77:88:99:aa:bb:cc:dd:ee:ff", Mark::Hex),
            ("S-1-5-18", Mark::Sid),
            ("S-1-5-21-1004336348-1177238915-682003330-512", Mark::Sid),
            ("192.0.2.1", Mark::Ip),
            ("2001:db8::1", Mark::Ip),
            ("::1", Mark::Ip),
            ("fe80::1%eth0", Mark::Ip),
            ("::ffff:192.0.2.1", Mark::Ip),
            ("2001:db8:1:2:3:4:5:6", Mark::Ip),
            (
                "SHA256:abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG",
                Mark::Hash,
            ),
            ("d41d8cd98f00b204e9800998ecf8427e", Mark::Hex),
            ("4f3b21c0", Mark::Hex),
            ("0x1f", Mark::Hex),
        ] {
            assert_eq!(typed(s.as_bytes(), 0), Some((s.len(), m)), "{s}");
        }
        for s in [
            "deadbeef",
            "dead::beef",
            "std::string",
            "256.1.1.1",
            "1.2.3",
            "1.2.3.4.5",
            "::",
            "0x",
            "0xzz",
            "12345678",
            "S-1",
            "a",
            "",
        ] {
            assert_eq!(typed(s.as_bytes(), 0), None, "{s}");
        }
        // Punctuation straight after an address is not part of it.
        assert_eq!(typed(b"2001:db8::1: hi", 0), Some((11, Mark::Ip)));
        assert_eq!(typed(b"192.0.2.1.", 0), Some((9, Mark::Ip)));
        assert_eq!(typed(b"192.0.2.1:443", 0), Some((9, Mark::Ip)));
    }

    #[test]
    fn the_word_lists_are_consistent() {
        for list in [KEPT_KEYS, CODE_WORDS, CODE_ID_WORDS] {
            for w in list {
                assert_eq!(normalise(w.as_bytes()), *w);
            }
        }
        for (k, _) in NAME_KEYS {
            assert_eq!(normalise(k.as_bytes()), *k);
            assert!(!KEPT_KEYS.contains(k), "{k} is in two lists");
        }
        for w in COMMON_WORDS {
            assert!(!OUTCOME_WORDS.contains(w), "{w} is in two lists");
        }
    }
}
