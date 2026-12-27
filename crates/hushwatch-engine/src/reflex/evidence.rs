//! What an event says about a host.
//!
//! | Event | About | What it is |
//! | --- | --- | --- |
//! | touch, sweep or port scan of a decoy, or its service over UDP | the visitor | sign `decoy_touched` |
//! | a decoy's service used, or a login, over TCP | the visitor | vote, Decoy |
//! | login with a planted name (SSH, MySQL, SQL Server) | the visitor | Act alone |
//! | signature in a completed connection, of a category in the settings | who is inside, else who began | vote, Signature |
//! | any other signature | the same | sign `signature_seen` |
//! | something on a list of known bad marks that is a vote by `tw-marks` | its machine of the home | vote, Signature |
//! | anything else on such a list | the same | sign `signature_seen` |
//! | failed logins to many accounts, told by the machine itself | who tried | vote, Log |
//! | a report of the engine about a host | the host | the sign of its rule, see [`of_rule`] |
//!
//! A list is one more way to know an attack by its marks, so it speaks in the same channel as
//! a signature: the two together are one kind of evidence, however many lists there are.
//!
//! Only votes lead to Act. Whatever could have been sent in another's name without
//! an answer has none: it is a sign, for Watch at most.
//!
//! **One event is one weak sign at most** for a host, whatever different rules make of
//! it: two weak ones are Watch, and they have to come from two events.

use super::{REPORTED, Settings};
use serde_json::Value;
use std::net::IpAddr;
use tw_event::{Event, Source, clean, proto};
use tw_marks::{Hit, Worth};
use tw_reflex::{Channel, Evidence, Sign, Strength};
use tw_rules::{Detection, PROVEN as LOGINS, Rules};

/// Whether OpenCanary writes this type only about a TCP connection that was completed.
/// Not over UDP, and not what its port scan module finds (5001 to 5005): that reads
/// single packets out of the firewall's log. A type that is not known proves nothing.
fn completed(code: i64) -> bool {
    match code {
        5001..=5005 => false,
        2000..=9999 | 12001 | 14001 | 16001..=18999 | 20001 => true,
        _ => false,
    }
}

/// The sign that a report of this rule is. Rules that find the same thing in different
/// ways are one: a computer that is switched off can be missed in five.
pub fn of_rule(rule: &str) -> Option<Sign> {
    // With a signature it is the same finding once more, and the signature counts for
    // itself.
    let rule = rule.strip_prefix("signature_and_").unwrap_or(rule);
    Some(match rule {
        "signature" => Sign::SignatureSeen,
        "slow_upload_udp" => Sign::SlowUpload,
        // One change is often told as both.
        "habit_changed_unproved" => Sign::HabitChanged,
        "agent_silent" | "lookups_silent" | "sensor_deaf" | "events_missing" | "job_missed"
        | "fading" => Sign::Absence,
        // These two are not names of rules.
        "decoy_touched" | "signature_seen" => return None,
        // The hits were evidence already, when the event came.
        "list_hit" | "list_hits" | "list_trouble" => return None,
        _ => return Sign::from_name(rule),
    })
}

/// What a vote is if it was read too late to be one.
pub fn too_late(e: Evidence) -> Evidence {
    Evidence::Sign(match e {
        Evidence::Sign(s) => s,
        Evidence::Vote(Channel::Decoy) | Evidence::PlantedLogin => Sign::DecoyTouched,
        Evidence::Vote(Channel::Signature) => Sign::SignatureSeen,
        Evidence::Vote(Channel::Log) => Sign::Spraying,
    })
}

/// Something about a host.
#[derive(Clone, Debug, PartialEq)]
pub struct Found {
    pub who: IpAddr,
    pub is: Evidence,
    pub what: String,
}

/// The address in an entity as `tw-key` writes it.
pub fn address(entity: &str) -> Option<IpAddr> {
    entity.strip_prefix("addr:")?.parse().ok()
}

/// All that an event says. `found` is what the rules made of it, and `hits` what of it is on
/// a list, the best first.
pub fn of(
    e: &Event,
    rules: &Rules,
    found: &[Detection],
    hits: &[Hit],
    set: &Settings,
) -> Vec<Found> {
    let visit = decoy(e);
    let decoy = visit.is_some();
    let mut out: Vec<Found> = visit.into_iter().collect();
    signature(e, rules, set, &mut out);
    // All are about the same machine and the same event, so the best one says it all.
    out.extend(hits.first().and_then(listed));
    for d in found {
        // The same visit once more.
        if d.rule == "canary" && decoy {
            continue;
        }
        if let (Some(who), Some(sign)) = (address(&d.entity), of_rule(d.rule)) {
            out.push(Found {
                who,
                is: Evidence::Sign(sign),
                what: format!("{REPORTED}{}", d.rule),
            });
        }
    }
    let weak = |f: &Found| matches!(f.is, Evidence::Sign(s) if set.strength(s) == Strength::Weak);
    let mut had: Vec<IpAddr> = vec![];
    out.retain(|f| {
        let again = weak(f) && had.contains(&f.who);
        if weak(f) {
            had.push(f.who);
        }
        !again
    });
    out
}

fn decoy(e: &Event) -> Option<Found> {
    let r = &e.raw;
    let tree = clean(e.host.as_deref().unwrap_or("?"), 64);
    let (who, code, planted, allowed) = match e.source {
        Source::Decoys => {
            let packets = matches!(e.kind.as_str(), "decoy.touch" | "decoy.sweep");
            // The kit says for itself how much of it is certain.
            let sure = r["confirmed"].as_f64().is_some_and(|c| c > 0.0);
            let code = r["code"].as_i64().filter(|_| sure && !packets);
            let planted = e.kind == "decoy.lead_used";
            let allowed = r["allowlisted"] == Value::Bool(true);
            (r["src"].as_str()?.parse().ok()?, code, planted, allowed)
        }
        Source::Opencanary => {
            let f = e.flow?;
            let code = r["logtype"].as_i64().filter(|c| *c >= 2000)?;
            let code = Some(code).filter(|_| f.proto == proto::TCP);
            (f.src_ip, code, false, false)
        }
        _ => return None,
    };
    if allowed {
        return None;
    }
    let (is, what) = match code.filter(|c| completed(*c)) {
        // Only these three tell a name that needs an answer of the decoy first.
        Some(c) if planted && LOGINS.contains(&c) => (
            Evidence::PlantedLogin,
            format!("tried to log in at decoy {tree} with a planted name"),
        ),
        Some(c) => (
            Evidence::Vote(Channel::Decoy),
            format!("used a service of decoy {tree} (type {c})"),
        ),
        // Nobody has a reason to send one.
        None => (
            Evidence::Sign(Sign::DecoyTouched),
            format!("sent packets to decoy {tree}"),
        ),
    };
    Some(Found { who, is, what })
}

fn listed(h: &Hit) -> Option<Found> {
    Some(Found {
        who: h.host?,
        is: match h.worth {
            Worth::Vote => Evidence::Vote(Channel::Signature),
            _ => Evidence::Sign(Sign::SignatureSeen),
        },
        what: format!("{} is on the list {}", h.mark, h.list),
    })
}

fn signature(e: &Event, rules: &Rules, set: &Settings, out: &mut Vec<Found>) {
    let Some(h) = rules.signature_hit(e) else {
        return;
    };
    let among = |c: &String| c.eq_ignore_ascii_case(&h.category);
    let vote = h.completed && set.vote_categories.iter().any(among);
    let what = format!("signature {}", h.label);
    let (is, what) = match vote {
        true => (
            Evidence::Vote(Channel::Signature),
            format!("{what}, in a completed connection"),
        ),
        // Two bad ones or five mild ones shortly after each other are worth a Watch.
        false => (Evidence::Sign(Sign::SignatureSeen), what),
    };
    out.extend(h.about.into_iter().map(|who| Found {
        who,
        is,
        what: what.clone(),
    }));
}
