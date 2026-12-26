//! Runs the samples of the shipped rules: generated connections, some of which
//! must give a notice and some that are near and must not.

use crate::contact::{Contact, Place, Side, Site};
use crate::file::{Answer, Gives, Proto, Sample, Shipped};
use crate::load::Profiles;
use crate::plan::{Counts, Device, Plan, Role, Strength, not_its_doing};
use crate::rule::{Rule, With};
use crate::{Problems, Says};
use serde_json::{Value, json};
use std::net::IpAddr;
use tw_event::{Event, Flow, Source, proto};

/// Addresses for documentation (RFC 5737).
const DEVICE: [u8; 4] = [192, 0, 2, 10];
const INSIDE: [u8; 4] = [192, 0, 2, 20];
const OUTSIDE: [u8; 4] = [198, 51, 100, 7];

fn site() -> Site {
    Site {
        internal: "192.0.2.0/24".parse().into_iter().collect(),
    }
}

/// The record of a sample as Zeek or Suricata would have written it.
fn event(s: &Sample, by: Source) -> Event {
    let other = if s.with == With::Outside {
        OUTSIDE
    } else {
        INSIDE
    };
    let mut ends = [IpAddr::from(DEVICE), IpAddr::from(other)];
    let mut bytes = [s.sent.unwrap_or(1_000), 1_000];
    if s.side == Side::Asked {
        ends.reverse();
        bytes.reverse();
    }
    let tcp = s.proto == Proto::Tcp;
    if s.answer == Answer::None {
        bytes[1] = 0;
    }
    let raw = match (by, s.name.is_some()) {
        (Source::Zeek, true) => json!({"established": s.answer == Answer::Data}),
        (_, true) => Value::Null,
        (Source::Zeek, false) => {
            let h = match (tcp, s.answer) {
                (true, Answer::Data) => "ShADadFf",
                (true, Answer::Accepted) => "ShAFf",
                (true, Answer::None) => "S",
                (false, Answer::None) => "D",
                (false, _) => "Dd",
            };
            json!({"history": h, "orig_ip_bytes": bytes[0], "resp_ip_bytes": bytes[1]})
        }
        (_, false) => {
            let (a, b) = match s.answer {
                Answer::Data => ("1b", "1b"),
                Answer::Accepted => ("13", "13"),
                Answer::None => ("02", "00"),
            };
            let flow = json!({"bytes_toserver": bytes[0], "bytes_toclient": bytes[1]});
            json!({"flow": flow, "tcp": {"tcp_flags_ts": a, "tcp_flags_tc": b}})
        }
    };
    let kind = match (by, s.name.is_some()) {
        (Source::Zeek, false) => "conn",
        (Source::Zeek, true) => "ssl",
        (_, false) => "flow",
        (_, true) => "tls",
    };
    let mut e = Event::new(by, kind, raw);
    e.flow = Some(Flow {
        src_ip: ends[0],
        dst_ip: ends[1],
        proto: if tcp { proto::TCP } else { proto::UDP },
        src_port: Some(50_000),
        dst_port: s.port,
        icmp: None,
    });
    e.domains = s.name.iter().cloned().collect();
    e
}

/// What a sample leads to, and which rules did it.
fn outcome(plan: &Plan, s: &Sample, by: Source) -> (Gives, Vec<String>) {
    let mut n = Counts::default();
    let (notices, allowed) = if let Some(f) = &s.finding {
        let place = if s.with == With::Outside {
            Place::Outside
        } else {
            Place::Inside
        };
        let v = plan.judge_finding(f, place);
        (v.notices, v.allowed)
    } else {
        let Some(c) = Contact::read(&event(s, by), &site(), &mut n) else {
            return (Gives::Nothing, vec![]);
        };
        if not_its_doing(&c, s.side) {
            return (Gives::Nothing, vec![]);
        }
        let v = plan.judge_contact(&c, s.side);
        (v.notices, v.allowed)
    };
    let names = notices.iter().map(|n| n.rule.to_string()).collect();
    match (notices.first(), allowed) {
        (Some(n), _) if n.strength == Strength::Full => (Gives::Full, names),
        (Some(_), _) => (Gives::Weaker, names),
        (None, Some(r)) => (Gives::Allowed, vec![r.name.clone()]),
        (None, None) => (Gives::Nothing, names),
    }
}

/// In how many things two samples differ.
fn apart(a: &Sample, b: &Sample) -> usize {
    [
        a.side != b.side,
        a.with != b.with,
        a.proto != b.proto,
        a.port != b.port,
        a.answer != b.answer,
        a.name != b.name,
        a.sent != b.sent,
        a.finding != b.finding,
    ]
    .iter()
    .filter(|x| **x)
    .count()
}

fn check_rule(p: &Profiles, f: &Shipped, r: &Rule, samples: &[Sample], wrong: &mut Vec<String>) {
    let role = Role {
        kind: f.kind.clone(),
        maker: f.maker.clone(),
        model: f.model.clone(),
    };
    let plan = p.plan(&Device {
        label: String::new(),
        roles: vec![role],
    });
    let mut say = |what: String| wrong.push(format!("{}: {}: {what}", f.file, r.name));
    let hits: Vec<&Sample> = samples
        .iter()
        .filter(|s| s.gives != Gives::Nothing)
        .collect();
    if hits.is_empty() || hits.len() == samples.len() {
        say("needs samples that it is about, and some near them that it is not".into());
    }
    for (i, s) in samples.iter().enumerate() {
        let n = i + 1;
        if s.with == With::Anywhere || s.finding.is_none() && s.port.is_none() {
            say(format!(
                "sample {n} must be inside or outside, with a port or a finding"
            ));
            continue;
        }
        if s.port.is_some_and(|p| p == 0) || s.finding.is_some() && s.port.is_some() {
            say(format!("sample {n} has a port that cannot be"));
        }
        if let Some(d) = &s.name {
            let d = crate::text::domain(d);
            if !["example", "example.com", "example.net", "example.org"]
                .iter()
                .any(|e| d.ends_with(&format!(".{e}")))
                && r.source.from != crate::Origin::Maker
            {
                say(format!("sample {n} needs an example name"));
            }
        }
        if (s.gives == Gives::Allowed) != (r.says == Says::May) && s.gives != Gives::Nothing {
            say(format!("sample {n} expects what such a rule cannot give"));
        }
        if s.gives == Gives::Nothing && !hits.iter().any(|h| apart(h, s) == 1) {
            say(format!(
                "sample {n} is not near: it must differ in one thing from one that counts"
            ));
        }
        let want = match s.gives {
            Gives::Nothing => vec![],
            _ => vec![r.name.clone()],
        };
        for by in [Source::Zeek, Source::Suricata] {
            let mut want = (s.gives, want.clone());
            // Suricata does not say whether a name was answered.
            if by == Source::Suricata && s.name.is_some() && want.0 == Gives::Full {
                want.0 = Gives::Weaker;
            }
            let got = outcome(&plan, s, by);
            // Another rule of the same kind may allow what this one is not about.
            let other =
                want.0 == Gives::Nothing && got.0 == Gives::Allowed && got.1 != [r.name.as_str()];
            if got != want && !other {
                say(format!(
                    "sample {n}, by {}: expected {want:?}, but it is {got:?}",
                    by.name()
                ));
            }
        }
    }
}

/// Runs all samples and says how many there were. The profiles must have been loaded
/// without the owner's file and without leaving anything out.
pub fn check(p: &Profiles) -> Result<usize, Problems> {
    let mut wrong = vec![];
    let mut n = 0;
    for (f, r, samples) in p.samples() {
        n += samples.len();
        check_rule(p, f, r, samples, &mut wrong);
    }
    Problems::from(wrong)?;
    Ok(n)
}
