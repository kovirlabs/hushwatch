//! The scanner: one pass over the message, left to right.
//!
//! At each position the first of these that applies wins, and the scan goes
//! on behind it: time, decoded name, HTTP request target, typed mask, then
//! what the byte itself asks for (`=`, a quoted JSON key, a digit, `<`).
//! The scanner looks back at most a fixed number of bytes and never returns
//! to a place it has left.

use crate::Field;
use crate::masks::{self, Mark, Role, is_alnum, is_letter, is_space, is_word, run};

/// A decoded name to look for.
#[derive(Debug)]
struct Name<'a> {
    value: &'a [u8],
    role: Role,
}

/// The names worth looking for: longest first, then by bytes, so that the
/// order in which the caller passed them does not matter. Of equal values
/// the role that comes first in [`Role`] stays.
fn names<'a>(fields: &[Field<'a>]) -> Vec<Name<'a>> {
    let mut out: Vec<Name<'a>> = fields
        .iter()
        .filter_map(|f| {
            let value = f.value.as_bytes().trim_ascii();
            if !usable_name(value) {
                return None;
            }
            let role = masks::name_role(f.name.as_bytes())?;
            Some(Name { value, role })
        })
        .collect();
    out.sort_by(|a, b| (b.value.len(), a.value, a.role).cmp(&(a.value.len(), b.value, b.role)));
    out.dedup_by(|later, first| later.value == first.value);
    out.truncate(masks::MAX_NAMES);
    out
}

/// Long enough, with a letter, not an ordinary word, and not something a
/// typed mask covers in full (a host field often holds an address). Hex is
/// the exception: `bedebe49` may well be somebody's name, and other names in
/// its place must give the same template.
fn usable_name(v: &[u8]) -> bool {
    (masks::MIN_NAME_BYTES..=masks::MAX_NAME_BYTES).contains(&v.len())
        && v.iter().any(|&c| is_letter(c))
        && !masks::listed(masks::OUTCOME_WORDS, v)
        && !masks::listed(masks::COMMON_WORDS, v)
        && masks::time(v, 0) != Some(v.len())
        && masks::typed(v, 0).is_none_or(|(e, m)| e != v.len() || m == Mark::Hex)
}

/// What to do with the value of a key.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Class {
    /// Read it like message text.
    Kept,
    /// Mask it, whatever it is.
    Name,
    /// Mask it, but keep outcome words.
    Other,
}

fn class(key: &[u8]) -> Class {
    if masks::name_role(key).is_some() {
        return Class::Name;
    }
    let whole = masks::normalise(key);
    let last = masks::normalise(masks::last_part(key));
    if masks::KEPT_KEYS.contains(&whole.as_str()) || masks::KEPT_KEYS.contains(&last.as_str()) {
        Class::Kept
    } else {
        Class::Other
    }
}

struct Scan<'a> {
    b: &'a [u8],
    out: Vec<u8>,
    names: Vec<Name<'a>>,
    /// First bytes of all names, to skip most places at once.
    first: [bool; 256],
    /// Before this position, names are not replaced: it is the one-word
    /// value of a kept key.
    no_names_before: usize,
    /// In the extension of a CEF message: values run to the next key.
    cef: bool,
    cef_tried: bool,
    /// End of the last `HTTP/<version>`.
    http_end: Option<usize>,
    /// An HTTP request line was seen: later quoted strings are free text of
    /// the client (referrer, user agent).
    after_request: bool,
    /// No closing `"` or `'` exists from here on.
    no_quote_from: [usize; 2],
    cut: bool,
}

/// The template text of a message that is already short enough.
pub(crate) fn scan(message: &str, cut: bool, fields: &[Field<'_>]) -> String {
    let names = names(fields);
    let mut first = [false; 256];
    for n in &names {
        first[usize::from(n.value[0])] = true;
    }
    let mut s = Scan {
        b: message.as_bytes(),
        out: Vec::with_capacity(message.len() + 16),
        names,
        first,
        no_names_before: 0,
        cef: false,
        cef_tried: false,
        http_end: None,
        after_request: false,
        no_quote_from: [usize::MAX; 2],
        cut,
    };
    let mut i = 0;
    while i < s.b.len() {
        let next = s.step(i);
        debug_assert!(next > i, "no progress at {i}");
        i = next.max(i + 1);
    }
    while s.out.last() == Some(&b' ') {
        s.out.pop();
    }
    if cut {
        s.out.extend_from_slice(b" <cut>");
    }
    // Pieces are only ever cut at ASCII bytes, so this never replaces
    // anything; it is here so that a mistake could not become a panic.
    String::from_utf8(s.out).unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned())
}

impl<'a> Scan<'a> {
    fn at(&self, i: usize) -> Option<u8> {
        self.b.get(i).copied()
    }

    fn before(&self, i: usize) -> Option<u8> {
        i.checked_sub(1).and_then(|p| self.at(p))
    }

    /// Copies message text; `<` is doubled, so that no literal text can look
    /// like a mask.
    fn literal(&mut self, from: usize, to: usize) {
        for &c in &self.b[from..to] {
            if c == b'<' {
                self.out.push(b'<');
            }
            self.out.push(c);
        }
    }

    fn mark(&mut self, m: &[u8]) {
        self.out.extend_from_slice(m);
    }

    fn space(&mut self) {
        if self.out.last().is_some_and(|&c| c != b' ') {
            self.out.push(b' ');
        }
    }

    /// Handles what stands at `i` and returns where to go on.
    fn step(&mut self, i: usize) -> usize {
        let c = self.b[i];
        if is_space(c) {
            self.space();
            return run(self.b, i, is_space);
        }
        let in_word = self.before(i).is_some_and(is_alnum);
        if !in_word {
            if let Some(e) = masks::time(self.b, i) {
                self.mark(b"<time>");
                return e;
            }
        }
        if let Some((e, role)) = self.name_at(i) {
            self.mark(role.mark());
            return e;
        }
        if !in_word {
            if let Some(e) = self.http(i).or_else(|| self.cef_header(i)) {
                return e;
            }
            if let Some((e, m)) = masks::typed(self.b, i) {
                if m == Mark::Hex && self.b[i..].starts_with(b"0x") && self.is_code(i, e) {
                    let code = self.b[i..e].to_ascii_lowercase();
                    self.mark(&code);
                } else {
                    self.mark(m.text());
                }
                return e;
            }
        }
        match c {
            b'=' => self.key_value(i),
            b'"' => self.quote(i),
            b'0'..=b'9' => self.number(i),
            b'+' | b'-' if self.is_sign(i) => {
                let digits = run(self.b, i + 1, |c| c.is_ascii_digit());
                if self.is_code(i + 1, digits) {
                    self.literal(i, i + 1);
                }
                i + 1
            }
            _ if is_letter(c) => {
                let e = run(self.b, i, is_letter);
                self.literal(i, e);
                e
            }
            _ => {
                self.literal(i, i + 1);
                i + 1
            }
        }
    }

    /// The longest decoded name that stands at `i` as whole words. `-` and
    /// `_` join words, so `bob` is not found in `bob-laptop`; a dot only
    /// joins on the left. A name directly before `=` is a key.
    fn name_at(&self, i: usize) -> Option<(usize, Role)> {
        if i < self.no_names_before || !self.first[usize::from(self.b[i])] {
            return None;
        }
        let joins = |c: u8| is_word(c) || c == b'-';
        if is_word(self.b[i]) {
            let p = self.before(i);
            let dotted = p == Some(b'.') && i >= 2 && is_word(self.b[i - 2]);
            if p.is_some_and(joins) || dotted {
                return None;
            }
        }
        self.names
            .iter()
            .find(|n| {
                self.b[i..].starts_with(n.value) && {
                    let e = i + n.value.len();
                    let last = self.b[e - 1];
                    let next = self.at(e);
                    next != Some(b'=') && !(is_word(last) && next.is_some_and(joins))
                }
            })
            .map(|n| (i + n.value.len(), n.role))
    }

    /// `GET /path` and `HTTP/1.1`.
    fn http(&mut self, i: usize) -> Option<usize> {
        let rest = &self.b[i..];
        if rest.starts_with(b"HTTP/") && rest.get(5).is_some_and(u8::is_ascii_digit) {
            let e = run(self.b, i + 5, |c| c.is_ascii_digit() || c == b'.');
            self.mark(b"HTTP/<n>");
            self.http_end = Some(e);
            if self.at(e) == Some(b'"') {
                self.after_request = true;
                self.out.push(b'"');
                return Some(e + 1);
            }
            return Some(e);
        }
        let m = masks::HTTP_METHODS.iter().find(|m| rest.starts_with(m))?;
        let target = i + m.len() + 1;
        let is_target = self.at(target - 1) == Some(b' ')
            && (self.at(target) == Some(b'/') || self.b[target..].starts_with(b"http"));
        if !is_target {
            return None;
        }
        self.literal(i, target);
        self.mark(b"<path>");
        Some(run(self.b, target, |c| !is_space(c) && c != b'"'))
    }

    /// `CEF:0|vendor|product|version|event id|name|severity|`. The version
    /// is masked, the rest says what the event is.
    fn cef_header(&mut self, i: usize) -> Option<usize> {
        if self.cef_tried || i > masks::MAX_CEF_START || !self.b[i..].starts_with(b"CEF:") {
            return None;
        }
        self.cef_tried = true;
        let end = self.b.len().min(i + masks::MAX_CEF_HEADER);
        let mut bars = Vec::with_capacity(7);
        let mut p = i + 4;
        while p < end && bars.len() < 7 {
            match self.b[p] {
                b'\\' => p += 1,
                b'|' => bars.push(p),
                _ => {}
            }
            p += 1;
        }
        if bars.len() < 7 {
            return None;
        }
        self.literal(i, bars[2] + 1);
        self.mark(b"<v>");
        self.literal(bars[3], bars[6] + 1);
        self.cef = true;
        Some(bars[6] + 1)
    }

    /// In a CEF extension a value ends before the next ` key=`.
    fn cef_value_end(&self, from: usize) -> usize {
        let mut j = from;
        while j < self.b.len() {
            if !is_space(self.b[j]) {
                j += 1;
                continue;
            }
            let k = run(self.b, j + 1, is_key);
            if k > j + 1 && self.at(k) == Some(b'=') {
                return j;
            }
            j = k.max(j + 1);
        }
        self.b.len()
    }

    /// `=` with a key before it.
    fn key_value(&mut self, i: usize) -> usize {
        let from = i.saturating_sub(masks::MAX_KEY);
        let key_len = self.b[from..i]
            .iter()
            .rev()
            .take_while(|&&c| is_key(c))
            .count();
        let key = &self.b[i - key_len..i];
        self.out.push(b'=');
        let v = i + 1;
        let starts_word = self
            .before(i - key_len)
            .is_none_or(|c| is_space(c) || c == b'|');
        if key.is_empty() || (self.cef && !starts_word) {
            return v;
        }
        let class = class(key);
        if self.cef {
            return self.value(class, v, self.cef_value_end(v), v);
        }
        if key == b"COMMAND" {
            // sudo: the command is the rest of the line.
            return self.value(class, v, self.b.len(), v);
        }
        if let Some(q @ (b'"' | b'\'')) = self.at(v) {
            if class == Class::Kept && v < self.no_names_before {
                return v;
            }
            return match self.closing_quote(v + 1, q) {
                Some(end) => self.quoted_value(class, v, end),
                None => self.unclosed_value(class, v),
            };
        }
        self.value(class, v, self.bare_end(v), v)
    }

    /// Where a value without quotes ends.
    fn bare_end(&self, from: usize) -> usize {
        run(self.b, from, |c| {
            !is_space(c)
                && !matches!(
                    c,
                    b',' | b';' | b'&' | b'|' | b')' | b']' | b'}' | b'>' | b'"'
                )
        })
    }

    /// A quote at `open` that is never closed: the value is read as if it
    /// had no quotes, so that a stray quote cannot swallow the rest of the
    /// message.
    fn unclosed_value(&mut self, class: Class, open: usize) -> usize {
        self.literal(open, open + 1);
        self.value(class, open + 1, self.bare_end(open + 1), open + 1)
    }

    /// A value between quotes at `open` and `end`. Returns the place after
    /// the closing quote, or after the opening one if the value is kept.
    fn quoted_value(&mut self, class: Class, open: usize, end: usize) -> usize {
        self.literal(open, open + 1);
        let next = self.value(class, open + 1, end, open + 1);
        if next < end || class == Class::Kept {
            return next;
        }
        if end < self.b.len() {
            self.literal(end, end + 1);
        }
        end + 1
    }

    /// Writes the value `from..to` by its class. A kept value is not written
    /// here: the scan goes on at `resume`.
    fn value(&mut self, class: Class, from: usize, to: usize, resume: usize) -> usize {
        let v = &self.b[from..to];
        if v.iter().all(|&c| is_space(c)) {
            return to.max(resume);
        }
        let one_word = !v.iter().any(|&c| is_space(c));
        match class {
            Class::Kept if !one_word => return resume,
            Class::Kept if v.len() <= masks::MAX_KEY => {
                self.no_names_before = self.no_names_before.max(to);
                return resume;
            }
            Class::Name => self.mark(b"<v>"),
            Class::Kept | Class::Other => self.masked(from, to),
        }
        to
    }

    /// `<v>`; `<v:down>` when the value has outcome words in it; or the
    /// value itself when it is an outcome word and nothing else.
    fn masked(&mut self, from: usize, to: usize) {
        let v = &self.b[from..to];
        if masks::listed(masks::OUTCOME_WORDS, v) {
            return self.literal(from, to);
        }
        let mut found: Vec<Vec<u8>> = Vec::new();
        for w in v.split(|&c| !is_word(c)) {
            if found.len() == masks::MAX_OUTCOMES {
                break;
            }
            let w = w.to_ascii_lowercase();
            if masks::listed(masks::OUTCOME_WORDS, &w) && !found.contains(&w) {
                found.push(w);
            }
        }
        self.mark(b"<v");
        for (n, w) in found.iter().enumerate() {
            self.out.push(if n == 0 { b':' } else { b',' });
            self.mark(w);
        }
        self.out.push(b'>');
    }

    /// The next `q` from `from` on that has no backslash before it. After
    /// one miss it is known that no later search can succeed.
    fn closing_quote(&mut self, from: usize, q: u8) -> Option<usize> {
        let kind = usize::from(q == b'\'');
        if from >= self.no_quote_from[kind] {
            return None;
        }
        let mut p = from;
        while p < self.b.len() {
            match self.b[p] {
                b'\\' => p += 1,
                c if c == q => return Some(p),
                _ => {}
            }
            p += 1;
        }
        if self.cut {
            // The closing quote was cut off with the rest.
            return Some(self.b.len());
        }
        self.no_quote_from[kind] = from;
        None
    }

    /// `"`: a JSON key, a quoted string after an HTTP request, or itself.
    fn quote(&mut self, i: usize) -> usize {
        if let Some((key_end, v)) = self.json_key(i) {
            self.literal(i, key_end);
            self.mark(b"\":");
            return self.json_value(class(&self.b[i + 1..key_end]), v);
        }
        if self.after_request {
            if let Some(end) = self.closing_quote(i + 1, b'"') {
                self.mark(b"\"<v>\"");
                return end + 1;
            }
        }
        self.literal(i, i + 1);
        i + 1
    }

    /// `"key" :` at `i`: where the key ends, and where its value starts.
    fn json_key(&self, i: usize) -> Option<(usize, usize)> {
        let window = &self.b[i + 1..self.b.len().min(i + 2 + masks::MAX_KEY)];
        let len = window
            .iter()
            .position(|&c| !(is_key(c) || matches!(c, b' ' | b'@')))?;
        let end = i + 1 + len;
        if len == 0 || self.at(end) != Some(b'"') {
            return None;
        }
        let near = |from: usize| {
            let to = self.b.len().min(from + 4);
            from + self.b[from.min(to)..to]
                .iter()
                .take_while(|&&c| is_space(c))
                .count()
        };
        let colon = near(end + 1);
        (self.at(colon) == Some(b':')).then(|| (end, near(colon + 1)))
    }

    fn json_value(&mut self, class: Class, v: usize) -> usize {
        match self.at(v) {
            None => v,
            Some(b'"') => match self.closing_quote(v + 1, b'"') {
                Some(end) => self.quoted_value(class, v, end),
                None => self.unclosed_value(class, v),
            },
            Some(b'{') => v,
            Some(b'[') if class == Class::Kept => v,
            Some(b'[') => match self.array_end(v + 1) {
                // However many entries it has.
                Some(end) => {
                    self.out.push(b'[');
                    self.value(class, v + 1, end, v + 1);
                    self.out.push(b']');
                    end + 1
                }
                None => v,
            },
            Some(_) => {
                let end = run(self.b, v, |c| {
                    !is_space(c) && !matches!(c, b',' | b'}' | b']')
                });
                self.value(class, v, end, v)
            }
        }
    }

    /// The `]` of an array that holds no object and no other array.
    fn array_end(&mut self, from: usize) -> Option<usize> {
        let mut p = from;
        while p < self.b.len() {
            match self.b[p] {
                b']' => return Some(p),
                b'[' | b'{' => return None,
                b'"' => p = self.closing_quote(p + 1, b'"')?,
                _ => {}
            }
            p += 1;
        }
        None
    }

    /// `-` or `+` that belongs to the number behind it.
    fn is_sign(&self, i: usize) -> bool {
        self.at(i + 1).is_some_and(|c| c.is_ascii_digit())
            && self
                .before(i)
                .is_none_or(|c| is_space(c) || matches!(c, b'=' | b'(' | b':' | b',' | b'['))
    }

    fn number(&mut self, i: usize) -> usize {
        let digits_end = run(self.b, i, |c| c.is_ascii_digit());
        let digits = digits_end - i;
        let before = self.before(i);
        let after_letter = before.is_some_and(is_letter);
        if (after_letter && digits <= masks::MAX_SUFFIX_DIGITS)
            || (digits <= masks::MAX_CODE_DIGITS && self.in_capitals(i))
        {
            self.literal(i, digits_end);
            return digits_end;
        }
        if !after_letter && (self.is_code(i, digits_end) || self.is_http_status(i, digits_end)) {
            self.literal(i, digits_end);
            return digits_end;
        }
        // 1.5 and 10.0.19045 are one number.
        let mut e = digits_end;
        while self.at(e) == Some(b'.') && self.at(e + 1).is_some_and(|c| c.is_ascii_digit()) {
            e = run(self.b, e + 1, |c| c.is_ascii_digit());
        }
        self.mark(b"<n>");
        e
    }

    /// Whether the digits at `i` continue a word of capitals, as in
    /// `CVE-2026-1234`, `ASA-6-302013` or `KB5034441`.
    fn in_capitals(&self, i: usize) -> bool {
        const LOOK_BACK: usize = 24;
        let from = i.saturating_sub(LOOK_BACK);
        let mut capital = false;
        for &c in self.b[from..i].iter().rev() {
            match c {
                b'A'..=b'Z' => capital = true,
                b'0'..=b'9' | b'-' | b'_' => {}
                _ if is_letter(c) => return false,
                _ => return capital,
            }
        }
        capital && from == 0
    }

    /// A whole number (or `0x` code) directly after a word such as `status`.
    fn is_code(&self, i: usize, end: usize) -> bool {
        const GAP: usize = 6;
        const WORD: usize = 24;
        let hex = self.b[i..].starts_with(b"0x");
        let longest = if hex { 10 } else { masks::MAX_CODE_DIGITS };
        let goes_on = self.at(end).is_some_and(is_word)
            || (self.at(end) == Some(b'.') && self.at(end + 1).is_some_and(|c| c.is_ascii_digit()));
        if end - i > longest || goes_on {
            return false;
        }
        let back = |to: usize, most: usize, f: &dyn Fn(u8) -> bool| {
            let n = self.b[to.saturating_sub(most)..to]
                .iter()
                .rev()
                .take_while(|&&c| f(c))
                .count();
            to - n
        };
        let word_end = back(i, GAP, &|c| {
            matches!(
                c,
                b' ' | b'\t' | b':' | b'=' | b'#' | b'"' | b'\'' | b'(' | b'+' | b'-'
            )
        });
        let word_start = back(word_end, WORD, &is_word);
        if word_end == i || word_start == word_end {
            return false;
        }
        let word = masks::normalise(&self.b[word_start..word_end]);
        if masks::CODE_WORDS.contains(&word.as_str()) {
            // `Logon Type: 3`, but also `Sub Status: 5`: the last word counts.
            return true;
        }
        if word != "id" {
            return false;
        }
        let e = back(word_start, 1, &|c| matches!(c, b' ' | b'-'));
        let s = back(e, WORD, &is_word);
        masks::CODE_ID_WORDS.contains(&masks::normalise(&self.b[s..e]).as_str())
    }

    /// Three digits from 100 to 599 straight after `HTTP/1.1"`.
    fn is_http_status(&self, i: usize, end: usize) -> bool {
        let Some(h) = self.http_end else {
            return false;
        };
        end - i == 3
            && (b'1'..=b'5').contains(&self.b[i])
            && !self.at(end).is_some_and(is_word)
            && i - h <= 2
            && self.b[h..i].iter().all(|c| matches!(c, b'"' | b' '))
    }
}

/// A byte of a key.
fn is_key(c: u8) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.' | b'-' | b'[' | b']')
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    /// Shortest of several runs, to keep other work on the machine out.
    fn cost(text: &str, fields: &[Field<'_>]) -> Duration {
        (0..3)
            .map(|_| {
                let t = Instant::now();
                std::hint::black_box(scan(text, false, fields));
                t.elapsed()
            })
            .min()
            .expect("three runs")
    }

    /// Without the length limit: 8 times the input may take about 8 times
    /// as long. Quadratic work would take 64 times as long.
    #[test]
    fn time_grows_in_line_with_length() {
        let long = "a ".repeat(120) + "b";
        let fields = [
            Field::new("user", &long),
            Field::new("host", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaab"),
        ];
        for piece in [
            "a",
            "a ",
            "1",
            "1.",
            "1-",
            "1:",
            "ab:",
            "ab-",
            "::",
            "f",
            "<",
            "=",
            "a=",
            "a=b ",
            "a =",
            "\"",
            "\\",
            "\\\"",
            "msg=\"",
            "msg='",
            "msg=\"a ",
            "msg=\"\\\" b='",
            "\"msg\":\"a ",
            "\"a\":[",
            "\"a\":[\"x ",
            "\"a\":[1,",
            "\"a\" ",
            "S-1-",
            "SHA256:a ",
            "HTTP/1 ",
            "GET /",
            "HTTP/1.1\" ",
            "Dec ",
            "2026-12-",
            "10:00:00.",
            "status ",
            "event id 1 ",
            "A-1",
            "\u{e9}",
            "\u{1f600} ",
        ] {
            for start in ["", "CEF:0|a|b|c|d|e|f|", "HTTP/1.1\" ", "msg=\"", "x='"] {
                let text = |bytes: usize| start.to_string() + &piece.repeat(bytes / piece.len());
                let (short, long) = (text(4_000), text(32_000));
                let small = cost(&short, &fields).max(Duration::from_micros(20));
                // One slow measurement on a busy machine is no proof.
                let linear = (0..4).any(|_| cost(&long, &fields) < small * 28);
                assert!(linear, "{start:?} then {piece:?} repeated");
            }
        }
    }
}
