//! Message templates: a log message with its changing parts replaced, and a
//! stable number for the result.
//!
//! ```
//! use tw_template::{Field, template};
//!
//! let t = template(
//!     "Failed password for bob from 192.0.2.5 port 51515 ssh2",
//!     &[Field::new("srcuser", "bob")],
//! );
//! assert_eq!(t.text, "Failed password for <user> from <ip> port <n> ssh2");
//! assert_eq!(t.id.to_string(), "0b9c56396e46cdfd");
//! ```
//!
//! No I/O, no global state, no learning: the same message with the same
//! fields gives the same template on every machine, always. The design is
//! approach A of the approved templates proposal (typed masks).
//!
//! # The masks, in order
//!
//! The scanner goes through the message once. At each place the first mask
//! that fits wins, and the scan goes on behind it.
//!
//! | | Mask | Finds |
//! | --- | --- | --- |
//! | 1 | `<time>` | ISO 8601, syslog, web-server and Windows dates, `HH:MM:SS` |
//! | 2 | `<user>` `<host>` `<device>` | decoded names given by the caller, longest first |
//! | 3 | `<path>` | the target of an HTTP request line; its version is `HTTP/<n>` |
//! | 4 | `<uuid>` | 8-4-4-4-12 hex digits |
//! | 5 | `<mac>` | 6 to 14 pairs of hex digits, or `aabb.ccdd.eeff`; longer runs of pairs are `<hex>` |
//! | 6 | `<sid>` | Windows security identifiers |
//! | 7 | `<ip>` | IPv6, then IPv4 (one mask, so the family makes no difference) |
//! | 8 | `<hash>` | `SHA256:` and similar with base64 behind it |
//! | 9 | `<hex>` | `0x...`; 8 or more hex digits with a digit and a letter; 16 or more with a letter |
//! | 10 | `<v>` | the value of `key=value` and of `"key":value` |
//! | 11 | `<n>` | numbers, with sign and decimal part |
//!
//! Time comes first because a user called `Dec` must not break a date, and
//! it leaves runs of more than three pairs to `<mac>`. Names come before the
//! other masks because `10.0.0.5-printer` is one name. A name that is itself
//! an address, hash or number is left to the typed masks; one that only
//! looks like hex (`bedebe49`) is a name.
//!
//! A typed mask starts where no letter or digit stands before it, and ends
//! where none follows. Units, ports and per cent signs therefore stay:
//! `<n>ms`, `<ip>:<n>`, `<n>%`. A version such as `1.24.0` is one `<n>`.
//! Runs of white space become one space. A cut message ends with `<cut>`.
//!
//! # `key=value`, JSON and CEF
//!
//! What happens to a value depends on its key (the lists are in
//! `masks.rs`; case, punctuation and the prefix `UNIFI` are ignored, and of
//! a dotted key the last part counts):
//!
//! - **Name keys** (`user`, `rhost`, `UNIFIclientAlias`): always `<v>`.
//! - **Kept keys** (`action`, `proto`, `status`, `msg`): the value is read
//!   like message text. In a value of one word, decoded names are not
//!   replaced, so a user called `quarantine` cannot hide
//!   `action=quarantine`.
//! - **All other keys**: `<v>`. Outcome words in the value survive: `link=up`
//!   stays as it is, and `note="port 3 is down"` becomes `note="<v:down>"`.
//!
//! An empty value stays empty. A value ends at the closing quote; without
//! quotes, or when the quote is never closed, at white space or one of `, ; & | ) ] } > "`. JSON arrays of plain
//! values become `[<v>]`, however many there are. After a CEF header
//! (`CEF:0|...`), values hold spaces and end before the next ` key=` or at
//! the end; the product version in the header is masked and the event ID,
//! name and severity stay. `COMMAND=` (sudo) takes the rest of the line.
//!
//! In a web-server line, quoted strings after the request (referrer, user
//! agent) become `"<v>"`, since the client writes them. Paths elsewhere stay,
//! with numbers and IDs in them masked: `/etc/shadow` and `/etc/hosts` are
//! different things.
//!
//! # Which numbers stay
//!
//! A number stays when the text around it says that it is a code:
//!
//! 1. A whole number of up to 7 digits, or `0x` with up to 8, directly after
//!    a code word: `status`, `code`, `error`, `type`, `level`, `rule`,
//!    `Event ID` and a few more.
//! 2. The three digits after `HTTP/1.1"`, from 100 to 599.
//! 3. Up to 7 digits that continue a word in capitals: `CVE-2026-1234`,
//!    `ASA-6-302013`, `KB5034441`.
//! 4. Up to 3 digits directly after a letter: `eth0`, `ssh2`, `sha256`.
//!
//! What this misses: a code with no such word near it, such as the Suricata
//! `[1:2001219:20]`; ports, so that port 22 and port 443 look the same; flags
//! written as 0 and 1 (`connected=1`); and `uid=0`. In the other direction, a
//! serial number behind a code word or in capitals (`INV-123456`) gives a
//! template for each value.
//!
//! # Decoded names
//!
//! The caller passes all decoded fields; only those whose name is in the
//! list of name keys are used, so a field like `action` can never remove
//! the word `block`. The mask is the role (`<user>`), not the exact field
//! name (`srcuser`).
//!
//! - Whole words only. `-` and `_` join words, so `root` is not found in
//!   `chroot`, nor `bob` in `bob-laptop`. Upper and lower case differ.
//! - Names under 3 or over 256 bytes, names without a letter, outcome words
//!   (`failed`, `allow`, `up`) and common log words (`the`, `password`,
//!   `user`) are not replaced. Without this, a user called `Failed` would
//!   give a failed and an accepted login one template. A longer name with
//!   such a word in it (`Block B Switch`) is replaced, so an account called
//!   `Failed password` can still hide those words of its own messages.
//! - The longest name wins, and at most 16 different names are looked for.
//! - Names are sorted before use, so **the order in which the caller passes
//!   them does not matter**. If two fields have the same value, the role is
//!   the first of user, host, device, everywhere in the message. Such a
//!   message then differs from one in which the two values differ.
//!
//! # Hostile input
//!
//! - A literal `<` is written `<<`, and no mask starts with `<<`. A user
//!   name such as `<ip>` therefore gives `<<ip>`, never a mask.
//! - The number is cut from a cryptographic hash, so that nobody can choose
//!   a text to get the number of another template.
//! - Work grows in line with the length, and at most [`MAX_MESSAGE_BYTES`]
//!   are read. A longer message is cut at the last space near the limit, or
//!   between two characters, and marked; where the cut falls depends on the
//!   lengths of the values before it, so such messages may not group.
//! - Bytes outside ASCII count as letters. No Unicode table is used: these
//!   change between Rust versions. A name in typographic quotes is
//!   therefore not found, and forms of the same letter are not unified.
//! - Whoever writes messages can still create many templates, by putting
//!   random words where no mask looks. The catalogue (T3) has to limit that.
//! - Text that looks exactly like another program's message gets that
//!   message's template. Only the caller knows the source.
//!
//! # Privacy
//!
//! **A template may hold a name, address or secret that no mask caught.**
//! It needs the same access rules and retention as the message. It may also
//! hold control characters or markup: escape it for display.
//!
//! # The number
//!
//! The first 8 bytes, read as a big-endian integer, of
//! `SHA-1("hushwatch-template" 0x00 | MASK_VERSION as 4 bytes, little-endian
//! | template text as UTF-8)`. What matters at 64 bits is that nobody finds
//! a text for a given number, and SHA-1 has no known weakness there; its
//! known collisions cost more than the 2^32 tries any 64-bit number allows.
//! It is already in the workspace for Community ID.
//!
//! # Changing the masks
//!
//! Any change that alters a template needs a new [`MASK_VERSION`], which
//! changes every number on purpose. `tests/mask_version.rs` holds a
//! fingerprint of the word lists, of the source of the masks, and of the
//! templates of many generated messages. It fails when one of them changes,
//! and says what to do. Stored numbers of another version must not be
//! compared with new ones: store the version next to the number.

#![forbid(unsafe_code)]

pub mod alert;
mod masks;
mod scan;

pub use masks::{MASK_VERSION, MAX_MESSAGE_BYTES, MAX_NAME_BYTES, MAX_NAMES, MIN_NAME_BYTES};

use sha1::{Digest, Sha1};
use std::borrow::Cow;
use std::fmt;

/// A field a decoder found in the message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Field<'a> {
    pub name: &'a str,
    pub value: &'a str,
}

impl<'a> Field<'a> {
    pub fn new(name: &'a str, value: &'a str) -> Self {
        Field { name, value }
    }
}

/// The number of a template. It is shown and parsed as 16 hex digits: as a
/// JSON number it would lose digits in readers that use floating point.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TemplateId(pub u64);

impl TemplateId {
    /// The number of a template text under this version of the mask list.
    pub fn of(text: &str) -> Self {
        let mut h = Sha1::new();
        h.update(b"hushwatch-template\0");
        h.update(MASK_VERSION.to_le_bytes());
        h.update(text.as_bytes());
        let digest = h.finalize();
        let mut first = [0u8; 8];
        first.copy_from_slice(&digest[..8]);
        TemplateId(u64::from_be_bytes(first))
    }
}

impl fmt::Display for TemplateId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:016x}", self.0)
    }
}

/// A message with its changing parts masked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Template {
    pub text: String,
    pub id: TemplateId,
    /// The message was longer than [`MAX_MESSAGE_BYTES`]; the text ends
    /// with `<cut>`.
    pub cut: bool,
}

/// The template of a message. `fields` are the fields decoded from it, in
/// any order; those that do not hold a name are ignored.
pub fn template(message: &str, fields: &[Field<'_>]) -> Template {
    let (message, cut) = shorten(message);
    let text = scan::scan(message, cut, fields);
    let id = TemplateId::of(&text);
    Template { text, id, cut }
}

/// Like [`template`], for bytes that may not be UTF-8. Invalid sequences
/// become U+FFFD first.
pub fn template_bytes(message: &[u8], fields: &[Field<'_>]) -> Template {
    // A few bytes over the limit, so that `shorten` still sees that it is
    // too long; the rest is never read.
    let most = message.len().min(MAX_MESSAGE_BYTES + 4);
    let text: Cow<'_, str> = String::from_utf8_lossy(&message[..most]);
    template(&text, fields)
}

/// Cuts a long message at a space near the limit, or else between two
/// characters.
fn shorten(message: &str) -> (&str, bool) {
    if message.len() <= MAX_MESSAGE_BYTES {
        return (message, false);
    }
    let mut end = MAX_MESSAGE_BYTES;
    while !message.is_char_boundary(end) {
        end -= 1;
    }
    let head = &message[..end];
    let space = head
        .bytes()
        .rposition(masks::is_space)
        .filter(|&p| end - p <= masks::CUT_WINDOW);
    (&head[..space.unwrap_or(end)], true)
}

/// All word lists and limits of the mask list as text. For the test that
/// ties them to [`MASK_VERSION`].
#[doc(hidden)]
pub fn mask_tables() -> String {
    masks::tables()
}
