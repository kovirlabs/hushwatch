//! One file: read, held within limits and checked by itself.

use crate::contact::{Side, Site};
use crate::rule::{FINDINGS, Layer, Origin, Rule, Says, Source, State, When, With};
use crate::text::{date, domain, good_domain, link, local, numbered, plain, private, slug};
use crate::{Problems, Settings};
use ipnet::IpNet;
use serde::Deserialize;
use std::net::IpAddr;
use toml::{Table, Value};
use tw_event::{clean, proto};

/// The version of the format that this program reads.
const SCHEMA: i64 = 1;
const REASON: usize = 500;
/// Entries in one list of a rule.
const LIST: usize = 100;
/// What names in the owner's file begin with, so that no update can bring the same.
pub(crate) const OWN: &str = "own-";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawShipped {
    #[serde(rename = "schema")]
    _schema: i64,
    layer: Layer,
    kind: String,
    maker: Option<String>,
    model: Option<String>,
    #[serde(default)]
    also: Vec<String>,
    title: String,
    /// Goes up with every change, for people.
    version: u32,
    rule: Vec<RawRule>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawOwner {
    #[serde(rename = "schema")]
    _schema: i64,
    layer: Layer,
    #[serde(default)]
    rule: Vec<RawRule>,
    #[serde(default)]
    off: Vec<RawOff>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawNames {
    #[serde(rename = "schema")]
    _schema: i64,
    used: Vec<String>,
    #[serde(default)]
    retired: Vec<Retired>,
}

/// A name that no rule has any more.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Retired {
    pub name: String,
    pub date: String,
    /// The rule that took its place, if one did.
    pub now: Option<String>,
    pub reason: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRule {
    name: String,
    says: Says,
    reason: String,
    status: State,
    source: RawSource,
    when: RawWhen,
    sent_at_most: Option<u64>,
    #[serde(rename = "for")]
    whom: Option<For>,
    samples: Option<Vec<Sample>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSource {
    from: String,
    link: Option<String>,
    date: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawWhen {
    side: Option<Side>,
    with: With,
    proto: Option<Proto>,
    #[serde(default)]
    ports: Vec<Value>,
    #[serde(default)]
    names: Vec<String>,
    #[serde(default)]
    addresses: Vec<String>,
    finding: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Proto {
    Tcp,
    Udp,
}

/// Which devices something in the owner's file is for. All that is given must fit.
#[derive(Clone, Debug, Default, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct For {
    pub device: Option<String>,
    pub kind: Option<String>,
    pub maker: Option<String>,
    pub model: Option<String>,
}

/// A shipped rule that the owner does not want.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawOff {
    rule: String,
    reason: String,
    #[serde(rename = "for")]
    whom: Option<For>,
}

#[derive(Clone, Debug)]
pub(crate) struct Off {
    pub rule: String,
    pub whom: For,
}

/// What a sample must lead to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Gives {
    Full,
    Weaker,
    Allowed,
    Nothing,
}

/// How far a connection got.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Answer {
    Data,
    Accepted,
    None,
}

/// A generated connection or finding.
#[derive(Clone, Debug, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Sample {
    pub gives: Gives,
    #[serde(default = "began")]
    pub side: Side,
    pub with: With,
    #[serde(default = "tcp")]
    pub proto: Proto,
    pub port: Option<u16>,
    #[serde(default = "data")]
    pub answer: Answer,
    pub name: Option<String>,
    pub sent: Option<u64>,
    pub finding: Option<String>,
}

fn began() -> Side {
    Side::Began
}
fn tcp() -> Proto {
    Proto::Tcp
}
fn data() -> Answer {
    Answer::Data
}

pub(crate) struct Shipped {
    pub file: String,
    /// What to call it on a page.
    pub title: String,
    pub layer: Layer,
    pub kind: String,
    pub maker: Option<String>,
    pub model: Option<String>,
    pub also: Vec<String>,
    pub rules: Vec<(Rule, Vec<Sample>)>,
}

#[derive(Default)]
pub(crate) struct Owner {
    pub rules: Vec<(Rule, For)>,
    pub off: Vec<Off>,
}

#[derive(Default)]
pub(crate) struct Names {
    pub used: Vec<String>,
    pub retired: Vec<Retired>,
}

/// Collects what is wrong, each with the place where it stands.
struct Wrong {
    file: String,
    all: Vec<String>,
}

impl Wrong {
    fn at(&mut self, place: &str, what: impl std::fmt::Display) {
        let place = clean(place, 90);
        self.all.push(format!("{}: {place}: {what}", self.file));
    }
}

fn depth(v: &Value) -> usize {
    match v {
        Value::Array(a) => 1 + a.iter().map(depth).max().unwrap_or(0),
        Value::Table(t) => 1 + t.values().map(depth).max().unwrap_or(0),
        _ => 0,
    }
}

/// Goes through all text, also names of fields.
fn texts(v: &Value, key: &str, see: &mut dyn FnMut(&str, &str)) {
    match v {
        Value::String(s) => see(s, key),
        Value::Array(a) => a.iter().for_each(|v| texts(v, key, see)),
        Value::Table(t) => {
            for (k, v) in t {
                see(k, "");
                texts(v, k, see);
            }
        }
        _ => {}
    }
}

/// Reads the text, and holds it within the limits before anything is made of it.
fn open<T: serde::de::DeserializeOwned>(
    file: &str,
    text: &str,
    set: &Settings,
    shipped: bool,
) -> Result<T, Problems> {
    let bad = |what: String| Problems(vec![format!("{file}: {what}")]);
    if text.len() > set.file_bytes {
        return Err(bad(format!("is larger than {} bytes", set.file_bytes)));
    }
    let explain = |e: toml::de::Error| {
        let from = e.span().map_or(0, |s| s.start.min(text.len()));
        let line = 1 + text.as_bytes()[..from]
            .iter()
            .filter(|b| **b == b'\n')
            .count();
        bad(format!("line {line}: {}", clean(e.message(), 300)))
    };
    let table: Table = toml::from_str(text).map_err(explain)?;
    let table = Value::Table(table);
    if depth(&table) > set.depth + 1 {
        return Err(bad(format!("goes deeper than {} levels", set.depth)));
    }
    match table.get("schema").and_then(Value::as_integer) {
        Some(SCHEMA) => {}
        Some(n) => return Err(bad(format!("schema {n} is not known here, only {SCHEMA}"))),
        None => return Err(bad(format!("needs schema = {SCHEMA}"))),
    }
    if shipped {
        let mut all = vec![];
        // Comments, too. What is written with escapes is only found in the values.
        for (i, l) in text.lines().enumerate() {
            if let Some(what) = private(l, true) {
                all.push(format!("{file}: line {}: {what}", i + 1));
            }
        }
        texts(&table, "", &mut |s, key| {
            if let Some(what) = private(s, key == "link") {
                all.push(format!("{file}: {what} in {:?}", clean(s, 80)));
            }
        });
        Problems::from(all)?;
    }
    toml::from_str(text).map_err(explain)
}

fn reason(w: &mut Wrong, place: &str, s: &str) {
    if s.trim().is_empty() {
        w.at(place, "the reason is missing");
    } else if s.len() > REASON || clean(s, REASON) != s {
        w.at(
            place,
            format!("the reason must be plain text of up to {REASON} bytes"),
        );
    }
}

fn source(w: &mut Wrong, place: &str, r: RawSource, shipped: bool) -> Option<Source> {
    let from = match r.from.as_str() {
        "job" => Origin::Job,
        "maker" => Origin::Maker,
        "owner" => Origin::Owner,
        "seen-here" => Origin::SeenHere,
        "seen-elsewhere" => {
            w.at(place, "rules from what was seen elsewhere are not taken");
            return None;
        }
        o => {
            w.at(place, format!("source {:?} is not known", clean(o, 40)));
            return None;
        }
    };
    if shipped && matches!(from, Origin::Owner | Origin::SeenHere) {
        w.at(place, "a shipped rule comes from the job or from the maker");
    }
    let (l, d) = (r.link.as_deref(), r.date.as_deref());
    if from == Origin::Maker && (l.is_none() || d.is_none()) {
        w.at(
            place,
            "a rule from the maker needs the link and the date it was read",
        );
    }
    if from == Origin::Job && l.is_some() {
        w.at(place, "a rule that follows from the job has no link");
    }
    if l.is_some_and(|l| !link(l)) {
        w.at(place, "the link must begin with https:// and name a host");
    }
    if d.is_some_and(|d| !date(d)) {
        w.at(place, "the date must be written as 2026-12-31");
    }
    Some(Source {
        from,
        link: r.link,
        date: r.date,
    })
}

fn port(v: &Value) -> Option<(u16, u16)> {
    let one = |s: &str| s.trim().parse::<u16>().ok();
    let (a, b) = match v {
        Value::Integer(n) => {
            let n = u16::try_from(*n).ok()?;
            (n, n)
        }
        Value::String(s) => {
            let (a, b) = s.split_once('-')?;
            (one(a)?, one(b)?)
        }
        _ => return None,
    };
    (1..=b).contains(&a).then_some((a, b))
}

fn net(s: &str) -> Option<IpNet> {
    let one = || {
        s.parse::<IpAddr>()
            .ok()
            .map(|a| IpNet::from(a.to_canonical()))
    };
    let n = s.parse::<IpNet>().ok().or_else(one)?;
    match n.addr() {
        // The addresses of contacts are written as IPv4 ones.
        IpAddr::V6(a) if a.to_ipv4_mapped().is_some() => {
            let len = n.prefix_len().checked_sub(96)?;
            IpNet::new(n.addr().to_canonical(), len).ok()
        }
        _ => Some(n.trunc()),
    }
}

fn when(w: &mut Wrong, place: &str, r: RawWhen, shipped: bool) -> Option<When> {
    if let Some(f) = &r.finding {
        let more = r.side.is_some() || r.proto.is_some();
        if more || !(r.ports.is_empty() && r.names.is_empty() && r.addresses.is_empty()) {
            w.at(place, "a finding goes with nothing but `with`");
        }
        let name = FINDINGS.into_iter().find(|n| n == f);
        if name.is_none() {
            w.at(place, format!("the finding must be one of {FINDINGS:?}"));
        }
        return name.map(|name| When::Finding { name, with: r.with });
    }
    let (Some(side), Some(p)) = (r.side, r.proto) else {
        w.at(place, "`when` needs side and proto, or a finding");
        return None;
    };
    if [r.ports.len(), r.names.len(), r.addresses.len()]
        .iter()
        .any(|n| *n > LIST)
    {
        w.at(place, format!("a list has more than {LIST} entries"));
        return None;
    }
    let ports: Vec<_> = r.ports.iter().filter_map(port).collect();
    if ports.len() < r.ports.len() {
        w.at(
            place,
            "a port is 1 to 65535, or two of them as \"8000-8010\"",
        );
    }
    let names: Vec<String> = r.names.iter().map(|n| domain(n)).collect();
    for n in &names {
        let below = n.strip_prefix("*.").unwrap_or(n);
        if !good_domain(below) {
            w.at(
                place,
                format!(
                    "{:?} is no name such as a.example.com or *.example.com",
                    clean(n, 80)
                ),
            );
        } else if shipped && numbered(below) {
            w.at(
                place,
                format!("{:?} seems to hold the number of one device", clean(n, 80)),
            );
        }
    }
    let addresses: Vec<IpNet> = r.addresses.iter().filter_map(|a| net(a)).collect();
    if addresses.len() < r.addresses.len() {
        w.at(place, "an address cannot be read");
    }
    let private = |n: &IpNet| {
        let inside = Site::default().internal;
        local(n.addr()) || inside.iter().any(|i| i.contains(n) || n.contains(i))
    };
    if shipped && addresses.iter().any(private) {
        w.at(place, "a private or local address");
    }
    let proto = match p {
        Proto::Tcp => proto::TCP,
        Proto::Udp => proto::UDP,
    };
    // Something that cannot be read must not turn into "any".
    let whole = ports.len() == r.ports.len() && addresses.len() == r.addresses.len();
    whole.then_some(When::Contact {
        side,
        with: r.with,
        proto,
        ports,
        names,
        addresses,
    })
}

fn rule(w: &mut Wrong, r: RawRule, layer: Layer) -> Option<(Rule, Vec<Sample>, Option<For>)> {
    let shipped = layer != Layer::Owner;
    let place = r.name.clone();
    if !slug(&r.name) {
        w.at(
            &place,
            "a name has small letters, digits and single `-`, up to 80",
        );
    }
    reason(w, &place, &r.reason);
    let when = when(w, &place, r.when, shipped);
    let source = source(w, &place, r.source, shipped);
    match (r.says, r.sent_at_most) {
        (Says::Should, None) => w.at(&place, "`should` needs sent_at_most"),
        (Says::Never | Says::May, Some(_)) => w.at(&place, "sent_at_most goes with `should`"),
        _ => {}
    }
    if r.says == Says::Should {
        if source.as_ref().is_some_and(|s| s.from == Origin::Job) {
            w.at(
                &place,
                "an amount cannot follow from the job: name who says so",
            );
        }
        if !matches!(&when, Some(When::Contact { names, .. }) if names.is_empty()) {
            w.at(
                &place,
                "an amount is only known for connections, without names",
            );
        }
    }
    if !shipped && r.samples.is_some() {
        w.at(&place, "samples are for shipped rules");
    }
    if shipped && r.whom.is_some() {
        w.at(&place, "`for` is only for the owner's file");
    }
    let rule = Rule {
        name: r.name,
        says: r.says,
        reason: r.reason,
        source: source?,
        state: r.status,
        layer,
        when: when?,
        sent_at_most: r.sent_at_most,
    };
    Some((rule, r.samples.unwrap_or_default(), r.whom))
}

fn too_many(w: &mut Wrong, n: usize, set: &Settings) -> bool {
    let most = set.rules_in_file;
    if n > most {
        w.at("rules", format!("{n} are more than {most}"));
    }
    n > most
}

pub(crate) fn shipped(file: &str, text: &str, set: &Settings) -> Result<Shipped, Problems> {
    let r: RawShipped = open(file, text, set, true)?;
    let mut w = Wrong {
        file: file.into(),
        all: vec![],
    };
    let given = (r.maker.is_some(), r.model.is_some());
    let fits = match r.layer {
        Layer::Kind => given == (false, false),
        Layer::Maker => given == (true, false),
        Layer::Model => given == (true, true),
        Layer::Owner => false,
    };
    if !fits {
        w.at(
            "layer",
            "kind, maker and model must be given as far as the layer goes",
        );
    }
    if r.title.trim().is_empty() || clean(&r.title, 80) != r.title || r.version == 0 {
        w.at(
            "title",
            "needs a title of up to 80 bytes, and a version from 1 on",
        );
    }
    if r.layer != Layer::Kind && !r.also.is_empty() {
        w.at("also", "only a kind has other names");
    }
    let mut start = String::new();
    for s in [Some(&r.kind), r.maker.as_ref(), r.model.as_ref()]
        .into_iter()
        .flatten()
        .chain(&r.also)
    {
        if !slug(s) || format!("{s}-") == OWN {
            w.at(s, "is not written as a name");
        }
    }
    for s in [Some(&r.kind), r.maker.as_ref(), r.model.as_ref()]
        .into_iter()
        .flatten()
    {
        start += s;
        start += "-";
    }
    let mut rules = vec![];
    if r.rule.is_empty() {
        w.at("rule", "there is none");
    }
    if !too_many(&mut w, r.rule.len(), set) {
        for raw in r.rule {
            if !raw.name.starts_with(&start) {
                w.at(&raw.name, format!("the name must begin with {start}"));
            }
            rules.extend(rule(&mut w, raw, r.layer).map(|(r, s, _)| (r, s)));
        }
    }
    Problems::from(w.all)?;
    Ok(Shipped {
        file: file.into(),
        title: r.title,
        layer: r.layer,
        kind: r.kind,
        maker: r.maker,
        model: r.model,
        also: r.also,
        rules,
    })
}

pub(crate) fn owner(file: &str, text: &str, set: &Settings) -> Result<Owner, Problems> {
    let r: RawOwner = open(file, text, set, false)?;
    let mut w = Wrong {
        file: file.into(),
        all: vec![],
    };
    if r.layer != Layer::Owner {
        w.at("layer", "must be \"owner\"");
    }
    let mut out = Owner::default();
    let written = |f: For| {
        let p = |s: Option<String>| s.map(|s| plain(&s));
        For {
            device: p(f.device),
            kind: p(f.kind),
            maker: p(f.maker),
            model: p(f.model),
        }
    };
    let nobody = |f: &For| {
        let all = [&f.device, &f.kind, &f.maker, &f.model];
        all.iter().all(|s| s.is_none()) || all.iter().any(|s| s.as_deref() == Some(""))
    };
    if too_many(&mut w, r.rule.len() + r.off.len(), set) {
        Problems::from(w.all)?;
        return Ok(out);
    }
    for raw in r.rule {
        if !raw.name.starts_with(OWN) {
            w.at(
                &raw.name,
                format!("a name in your own file begins with {OWN}"),
            );
        }
        if out.rules.iter().any(|(r, _)| r.name == raw.name) {
            w.at(&raw.name, "there are two of this name");
        }
        let Some((rule, _, whom)) = rule(&mut w, raw, Layer::Owner) else {
            continue;
        };
        let whom = written(whom.unwrap_or_default());
        if nobody(&whom) {
            w.at(
                &rule.name,
                "needs `for` with a device, kind, maker or model",
            );
        }
        out.rules.push((rule, whom));
    }
    for o in r.off {
        reason(&mut w, &o.rule, &o.reason);
        let whom = o.whom.map(written);
        if whom.as_ref().is_some_and(nobody) {
            w.at(&o.rule, "`for` names nothing");
        }
        // As somebody would type it.
        out.off.push(Off {
            rule: plain(&o.rule),
            whom: whom.unwrap_or_default(),
        });
    }
    Problems::from(w.all)?;
    Ok(out)
}

pub(crate) fn names(file: &str, text: &str, set: &Settings) -> Result<Names, Problems> {
    let r: RawNames = open(file, text, set, true)?;
    let mut w = Wrong {
        file: file.into(),
        all: vec![],
    };
    for x in &r.retired {
        reason(&mut w, &x.name, &x.reason);
        if !date(&x.date) {
            w.at(&x.name, "the date must be written as 2026-12-31");
        }
    }
    Problems::from(w.all)?;
    Ok(Names {
        used: r.used,
        retired: r.retired,
    })
}
