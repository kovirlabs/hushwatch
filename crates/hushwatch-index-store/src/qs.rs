//! The Lucene query syntax of `query_string` (what people type in a search
//! box), and the smaller one of `simple_query_string`.

use crate::error::{Error, Result};
use crate::query::{Bool, Leaf, Q, Range, count_clause};
use serde_json::{Value, json};

#[derive(Clone, Debug, Default)]
pub struct Options {
    /// Fields for a word with no field; empty for the index's default.
    pub fields: Vec<String>,
    pub and: bool,
    pub lenient: bool,
    pub tz: Option<String>,
}

fn bad(why: impl std::fmt::Display) -> Error {
    Error::new(
        400,
        "query_shard_exception",
        format!("Failed to parse query: {why}"),
    )
}

struct P<'a> {
    s: Vec<char>,
    at: usize,
    opt: &'a Options,
    depth: usize,
    /// Clauses in the whole query so far, this string's included.
    clauses: &'a mut usize,
}

#[derive(Clone, Copy, PartialEq)]
enum Occur {
    Must,
    Should,
    Not,
}

/// A word as typed: text with escapes resolved, and which characters are
/// live wildcards.
#[derive(Default, Clone)]
struct Word {
    text: String,
    /// The same with wildcard syntax: literal `*`, `?` and `\` escaped.
    pattern: String,
    wild: bool,
    quoted: bool,
}

pub fn query_string(s: &str, opt: &Options, clauses: &mut usize) -> Result<Q> {
    let mut p = P {
        s: s.chars().collect(),
        at: 0,
        opt,
        depth: 0,
        clauses,
    };
    let q = p.or(None)?;
    if p.at < p.s.len() {
        return Err(bad(format!("unexpected [{}]", p.s[p.at])));
    }
    Ok(q.unwrap_or(Q::None))
}

impl P<'_> {
    fn count(&mut self) -> Result<()> {
        count_clause(self.clauses)
    }
    fn peek(&self) -> Option<char> {
        self.s.get(self.at).copied()
    }
    fn space(&mut self) {
        while self.peek().is_some_and(char::is_whitespace) {
            self.at += 1;
        }
    }
    fn eat(&mut self, w: &str) -> bool {
        let w: Vec<char> = w.chars().collect();
        let end = self.at + w.len();
        if self.s.get(self.at..end) != Some(&w[..]) {
            return false;
        }
        let word = w[0].is_alphabetic();
        let after = self.s.get(end).copied();
        if word && after.is_some_and(|c| !c.is_whitespace() && c != '(' && c != ')') {
            return false;
        }
        self.at = end;
        true
    }

    /// Clauses joined the way Lucene's classic parser joins them: `AND`
    /// makes both sides required, `OR` leaves them optional.
    fn or(&mut self, field: Option<&str>) -> Result<Option<Q>> {
        self.depth += 1;
        if self.depth > 20 {
            return Err(bad("too many parentheses"));
        }
        let mut out: Vec<(Occur, Q)> = Vec::new();
        loop {
            self.space();
            let (mut and, mut or) = (false, false);
            if !out.is_empty() {
                if self.eat("AND") || self.eat("&&") {
                    and = true;
                } else if self.eat("OR") || self.eat("||") {
                    or = true;
                }
                self.space();
            }
            if self.peek().is_none_or(|c| c == ')') {
                if and || or {
                    return Err(bad("nothing follows AND or OR"));
                }
                break;
            }
            let mut occur = None;
            if self.eat("NOT") || self.eat("!") || self.eat("-") {
                occur = Some(Occur::Not);
            } else if self.eat("+") {
                occur = Some(Occur::Must);
            }
            self.space();
            let q = self.clause(field)?;
            if and
                && let Some(last) = out.last_mut()
                && last.0 == Occur::Should
            {
                last.0 = Occur::Must;
            }
            if or
                && self.opt.and
                && let Some(last) = out.last_mut()
                && last.0 == Occur::Must
            {
                last.0 = Occur::Should;
            }
            let occur = occur.unwrap_or(if and || self.opt.and && !or {
                Occur::Must
            } else {
                Occur::Should
            });
            out.push((occur, q));
        }
        self.depth -= 1;
        Ok(match out.len() {
            0 => None,
            1 if out[0].0 != Occur::Not => out.pop().map(|x| x.1),
            _ => {
                let mut b = Bool::default();
                for (o, q) in out {
                    match o {
                        Occur::Must => b.must.push(q),
                        Occur::Should => b.should.push(q),
                        Occur::Not => b.must_not.push(q),
                    }
                }
                Some(Q::Bool(Box::new(b)))
            }
        })
    }

    fn clause(&mut self, field: Option<&str>) -> Result<Q> {
        let c = self.peek().ok_or_else(|| bad("a clause is missing"))?;
        self.count()?;
        let q = match c {
            '(' => {
                self.at += 1;
                let q = self.or(field)?;
                if !self.eat(")") {
                    return Err(bad("a closing parenthesis is missing"));
                }
                q.unwrap_or(Q::None)
            }
            '[' | '{' => self.range(field)?,
            '/' => {
                self.at += 1;
                let mut re = String::new();
                loop {
                    match self.peek() {
                        None => return Err(bad("a closing slash is missing")),
                        Some('/') => break,
                        Some('\\') if self.s.get(self.at + 1) == Some(&'/') => self.at += 1,
                        _ => {}
                    }
                    re.extend(self.peek());
                    self.at += 1;
                }
                self.at += 1;
                self.leaf(
                    field,
                    Leaf::Regexp {
                        value: re,
                        ci: false,
                    },
                )
            }
            '>' | '<' => {
                let gt = c == '>';
                self.at += 1;
                let eq = self.eat("=");
                self.space();
                let v = Some(json!(self.word()?.text));
                let mut r = Range {
                    tz: self.opt.tz.clone(),
                    ..Range::default()
                };
                match (gt, eq) {
                    (true, true) => r.gte = v,
                    (true, false) => r.gt = v,
                    (false, true) => r.lte = v,
                    (false, false) => r.lt = v,
                }
                self.leaf(field, Leaf::Range(Box::new(r)))
            }
            _ => {
                let w = self.word()?;
                if field.is_none() && !w.quoted && self.peek() == Some(':') {
                    self.at += 1;
                    self.space();
                    if w.text == "_exists_" {
                        let f = self.word()?;
                        self.leaf(Some(&f.pattern_or_text()), Leaf::Exists)
                    } else {
                        let f = w.pattern_or_text();
                        // `*:*` is everything.
                        if f == "*" && self.eat("*") {
                            return Ok(Q::All);
                        }
                        return self.clause(Some(&f));
                    }
                } else if !w.quoted && ["", "AND", "OR"].contains(&w.text.as_str()) {
                    return Err(bad(format!("unexpected [{c}]")));
                } else {
                    self.words(field, w)?
                }
            }
        };
        // Boosts only change the order by score.
        if self.eat("^") {
            let b = self.word()?.text;
            let b: f32 = b.parse().map_err(|_| bad(format!("bad boost [{b}]")))?;
            return Ok(Q::Boost(Box::new(q), b));
        }
        Ok(q)
    }

    fn words(&mut self, field: Option<&str>, w: Word) -> Result<Q> {
        if w.quoted {
            let mut slop = 0;
            if self.eat("~") {
                let n = self.word()?.text;
                slop = n.parse().map_err(|_| bad(format!("bad distance [{n}]")))?;
            }
            let leaf = Leaf::Phrase {
                text: w.text,
                slop,
                prefix: false,
                lenient: self.opt.lenient,
            };
            return Ok(self.leaf(field, leaf));
        }
        if self.peek() == Some('~') {
            return Err(Error::unsupported("fuzzy words (`~`) in [query_string]"));
        }
        if w.wild {
            if w.pattern == "*" {
                return Ok(match field {
                    None => Q::All,
                    Some(_) => self.leaf(field, Leaf::Exists),
                });
            }
            return Ok(self.leaf(
                field,
                Leaf::Wildcard {
                    value: w.pattern,
                    ci: false,
                },
            ));
        }
        let leaf = Leaf::Match {
            text: Value::String(w.text),
            and: self.opt.and,
            msm: None,
            lenient: self.opt.lenient,
        };
        Ok(self.leaf(field, leaf))
    }

    fn leaf(&self, field: Option<&str>, leaf: Leaf) -> Q {
        match field {
            Some(f) if f.contains('*') => Q::Multi {
                fields: vec![f.into()],
                leaf,
            },
            Some(f) => Q::Leaf(f.into(), leaf),
            None => match &self.opt.fields[..] {
                [f] if !f.contains('*') => Q::Leaf(f.clone(), leaf),
                f => Q::Multi {
                    fields: f.to_vec(),
                    leaf,
                },
            },
        }
    }

    fn range(&mut self, field: Option<&str>) -> Result<Q> {
        let open = self.peek();
        self.at += 1;
        let end = |this: &mut Self| -> Result<Option<Value>> {
            this.space();
            let w = this.word()?;
            Ok((w.pattern != "*" || w.quoted).then(|| json!(w.text)))
        };
        let from = end(self)?;
        self.space();
        if !self.eat("TO") {
            return Err(bad("a range needs TO"));
        }
        let to = end(self)?;
        self.space();
        let mut r = Range {
            tz: self.opt.tz.clone(),
            ..Range::default()
        };
        if open == Some('[') {
            r.gte = from
        } else {
            r.gt = from
        }
        if self.eat("]") {
            r.lte = to;
        } else if self.eat("}") {
            r.lt = to;
        } else {
            return Err(bad("a range must end in ] or }"));
        }
        Ok(self.leaf(field, Leaf::Range(Box::new(r))))
    }

    fn word(&mut self) -> Result<Word> {
        let mut w = Word::default();
        if self.eat("\"") {
            w.quoted = true;
            loop {
                match self.peek() {
                    None => return Err(bad("a closing quote is missing")),
                    Some('"') => break,
                    Some('\\') => self.at += 1,
                    _ => {}
                }
                w.text.extend(self.peek());
                self.at += 1;
            }
            self.at += 1;
            w.pattern = w.text.clone();
            return Ok(w);
        }
        while let Some(c) = self.peek() {
            match c {
                '\\' => {
                    self.at += 1;
                    let c = self
                        .peek()
                        .ok_or_else(|| bad("nothing follows a backslash"))?;
                    w.text.push(c);
                    if matches!(c, '*' | '?' | '\\') {
                        w.pattern.push('\\');
                    }
                    w.pattern.push(c);
                }
                '*' | '?' => {
                    w.wild = true;
                    w.text.push(c);
                    w.pattern.push(c);
                }
                ':' | '(' | ')' | '[' | ']' | '{' | '}' | '"' | '^' | '~' => break,
                c if c.is_whitespace() => break,
                c => {
                    w.text.push(c);
                    w.pattern.push(c);
                }
            }
            self.at += 1;
        }
        Ok(w)
    }
}

impl Word {
    fn pattern_or_text(&self) -> String {
        if self.wild {
            self.pattern.clone()
        } else {
            self.text.clone()
        }
    }
}

/// `simple_query_string`: `+` and, `|` or, `-` not, quotes, a trailing `*`,
/// and parentheses. It never fails on what is typed; stray operators are
/// skipped.
pub fn simple(s: &str, opt: &Options, clauses: &mut usize) -> Result<Q> {
    let mut p = P {
        s: s.chars().collect(),
        at: 0,
        opt,
        depth: 0,
        clauses,
    };
    let mut parts = Vec::new();
    while p.at < p.s.len() {
        if let Some((q, _)) = simple_at(&mut p, 0)? {
            parts.push(q);
        }
        // A closing parenthesis with no opening one.
        p.at += 1;
    }
    Ok(join(parts, opt.and))
}

fn join(mut parts: Vec<Q>, and: bool) -> Q {
    match parts.len() {
        0 => Q::None,
        1 => parts.remove(0),
        _ if and => Q::Bool(Box::new(Bool {
            must: parts,
            ..Bool::default()
        })),
        _ => Q::Bool(Box::new(Bool {
            should: parts,
            ..Bool::default()
        })),
    }
}

/// Deepest tree one simple query string may make.
const MAX_HEIGHT: usize = 20;

/// Clauses up to a closing parenthesis, and how many levels they nest.
/// Operators have no precedence, so each change of operator is a level;
/// clauses under the same operator share one.
fn simple_at(p: &mut P, depth: usize) -> Result<Option<(Q, usize)>> {
    if depth > MAX_HEIGHT {
        return Err(bad("too many parentheses"));
    }
    let mut parts: Vec<Q> = Vec::new();
    let mut parts_and = p.opt.and;
    let mut height = 1;
    let mut op_and = p.opt.and;
    let mut not = false;
    loop {
        p.space();
        let Some(c) = p.peek() else { break };
        let q = match c {
            ')' => break,
            '+' => {
                op_and = true;
                p.at += 1;
                continue;
            }
            '|' => {
                op_and = false;
                p.at += 1;
                continue;
            }
            '-' => {
                not = !not;
                p.at += 1;
                continue;
            }
            '(' => {
                p.at += 1;
                let q = simple_at(p, depth + 1)?;
                p.at += 1;
                q
            }
            _ => {
                let start = p.at;
                let quoted = c == '"' && p.s[start + 1..].contains(&'"');
                if quoted {
                    let w = p.word()?;
                    let q = p.leaf(
                        None,
                        Leaf::Phrase {
                            text: w.text,
                            slop: 0,
                            prefix: false,
                            lenient: p.opt.lenient,
                        },
                    );
                    Some((q, 1))
                } else {
                    while p.peek().is_some_and(|c| {
                        !c.is_whitespace() && !"()|+\"".contains(c) || p.at == start
                    }) {
                        p.at += 1;
                    }
                    let w: String = p.s[start..p.at].iter().collect();
                    if w.contains('~') {
                        return Err(Error::unsupported("`~` in [simple_query_string]"));
                    }
                    let q = match w.strip_suffix('*') {
                        Some("") => Q::All,
                        // Words are stored in lower case; keywords as they are.
                        Some(pre) => p.leaf(
                            None,
                            Leaf::Prefix {
                                value: pre.into(),
                                ci: false,
                            },
                        ),
                        None => p.leaf(
                            None,
                            Leaf::Match {
                                text: json!(w),
                                and: p.opt.and,
                                msm: None,
                                lenient: p.opt.lenient,
                            },
                        ),
                    };
                    Some((q, 1))
                }
            }
        };
        let Some((mut q, mut h)) = q else { continue };
        p.count()?;
        if not {
            q = Q::Bool(Box::new(Bool {
                must_not: vec![q],
                ..Bool::default()
            }));
            h += 1;
            not = false;
        }
        if parts.len() > 1 && op_and != parts_and {
            parts = vec![join(parts, parts_and)];
            height += 1;
        }
        if !parts.is_empty() {
            parts_and = op_and;
            h += 1;
        }
        parts.push(q);
        height = height.max(h);
        if height > MAX_HEIGHT {
            return Err(bad("the clauses nest too deeply"));
        }
        op_and = p.opt.and;
    }
    Ok((!parts.is_empty()).then(|| (join(parts, parts_and), height)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn show(q: &Q) -> String {
        let list = |v: &[Q], c: &str| {
            v.iter()
                .map(|q| format!("{c}{}", show(q)))
                .collect::<Vec<_>>()
        };
        match q {
            Q::All => "ALL".into(),
            Q::None => "NONE".into(),
            Q::Bool(b) => {
                let mut v = list(&b.must, "+");
                v.extend(list(&b.should, ""));
                v.extend(list(&b.must_not, "-"));
                format!("({})", v.join(" "))
            }
            Q::Boost(q, b) => format!("{}^{b}", show(q)),
            Q::Leaf(f, l) => format!("{f}:{}", leaf(l)),
            Q::Multi { fields, leaf: l } => format!("{fields:?}:{}", leaf(l)),
            _ => "?".into(),
        }
    }

    fn leaf(l: &Leaf) -> String {
        match l {
            Leaf::Match { text, .. } => text.as_str().unwrap().into(),
            Leaf::Phrase { text, slop, .. } => format!("\"{text}\"~{slop}"),
            Leaf::Wildcard { value, .. } => format!("w{value}"),
            Leaf::Prefix { value, .. } => format!("p{value}"),
            Leaf::Regexp { value, .. } => format!("/{value}/"),
            Leaf::Exists => "*".into(),
            Leaf::Range(r) => format!("{:?},{:?},{:?},{:?}", r.gt, r.gte, r.lt, r.lte)
                .replace("None", "_")
                .replace("Some", ""),
            _ => "?".into(),
        }
    }

    #[test]
    fn lucene_syntax() {
        let o = Options {
            fields: vec!["_all".into()],
            ..Options::default()
        };
        for (s, want) in [
            ("a b", "(_all:a _all:b)"),
            ("a AND b", "(+_all:a +_all:b)"),
            ("a AND b OR c", "(+_all:a +_all:b _all:c)"),
            ("a NOT b", "(_all:a -_all:b)"),
            ("-b", "(-_all:b)"),
            (
                "rule.level:>=10 AND data.srcip:192.0.2.1",
                "(+rule.level:_,(String(\"10\")),_,_ +data.srcip:192.0.2.1)",
            ),
            ("full_log:\"a \\\"b\\\"\"~2", "full_log:\"a \"b\"\"~2"),
            ("x:(a OR b)^3", "(x:a x:b)^3"),
            ("x:[1 TO *}", "x:_,(String(\"1\")),_,_"),
            ("x:*", "x:*"),
            ("_exists_:x", "x:*"),
            ("*", "ALL"),
            ("*:*", "ALL"),
            ("x:ab*c?", "x:wab*c?"),
            ("x:a\\*b", "x:a*b"),
            ("data.*:v", "[\"data.*\"]:v"),
            ("/a\\/b/", "_all:/a/b/"),
            ("", "NONE"),
            ("ORDER ANDY", "(_all:ORDER _all:ANDY)"),
        ] {
            assert_eq!(show(&query_string(s, &o, &mut 0).unwrap()), want, "{s}");
        }
        for s in ["(a", "a)", "\"a", "a AND", "x:[1 2]", "a~", "AND"] {
            assert!(query_string(s, &o, &mut 0).is_err(), "{s}");
        }
    }

    #[test]
    fn simple_syntax_takes_anything() {
        let o = Options {
            fields: vec!["t".into()],
            ..Options::default()
        };
        for (s, want) in [
            ("a b", "(t:a t:b)"),
            ("a + b", "(+t:a +t:b)"),
            ("a -b", "(t:a (-t:b))"),
            ("\"a b\" c*", "(t:\"a b\"~0 t:pc)"),
            ("(a | b) + c", "(+(t:a t:b) +t:c)"),
            ("a + b + c d", "((+t:a +t:b +t:c) t:d)"),
            ("a | b + c", "(+(t:a t:b) +t:c)"),
            ("*", "ALL"),
            (")(", "NONE"),
        ] {
            assert_eq!(show(&simple(s, &o, &mut 0).unwrap()), want, "{s}");
        }
    }
}
