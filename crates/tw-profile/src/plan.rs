//! The rules for one device, and what they say about one connection.

use crate::contact::{Contact, Place, Proof, Side};
use crate::rule::{Origin, Rule, When};
use crate::text::plain;
use serde::Serialize;
use std::collections::BTreeMap;
use std::sync::Arc;

/// One kind of a device, as the owner labelled it.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct Role {
    pub kind: String,
    pub maker: Option<String>,
    pub model: Option<String>,
}

/// A device, in the owner's words.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct Device {
    /// What the owner's file calls it.
    pub label: String,
    /// A server can have several.
    pub roles: Vec<Role>,
}

/// How much is behind a notice.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Strength {
    /// The device began the connection, and data came back.
    Full,
    /// The sender may be forged, or somebody else began.
    Weaker,
}

/// Something that does not fit the kind of a device. To be shown, and nothing else:
/// it is no vote, asks for no action, and says nothing about other reports.
#[derive(Clone, Copy, Debug, PartialEq, Serialize)]
pub struct Notice<'a> {
    pub rule: &'a str,
    /// The kind whose rule it is. Empty for a rule of the owner.
    pub kind: &'a str,
    pub reason: &'a str,
    pub source: Origin,
    pub link: Option<&'a str>,
    pub strength: Strength,
}

/// What happened to everything that was looked at.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Counts {
    /// Events read as a connection or a name, and events that are neither.
    pub contacts: u64,
    pub other_events: u64,
    /// Connections and findings held against the rules of a device. Each of them is
    /// in exactly one of the numbers below, up to `noticed`.
    pub looked_at: u64,
    pub address_not_its_own: u64,
    pub direction_unknown: u64,
    /// One UDP packet from a port in [`crate::Settings::late_answers`], and nothing back,
    /// by that port. It may be an answer that came late, or a device that hides so.
    pub maybe_a_late_answer: BTreeMap<u16, u64>,
    pub no_single_machine: u64,
    /// Somebody asked the device, and it did not answer. That is not its doing.
    pub not_answered: u64,
    pub fits: u64,
    pub allowed_by_other_kind: u64,
    pub allowed_by_owner: u64,
    pub noticed: u64,
    /// Without a notice, and whether the other side is inside was not certain.
    pub place_unsure: u64,
    /// One connection can break several rules.
    pub notices_full: u64,
    pub notices_weaker: u64,
}

struct Own {
    kind: String,
    rules: Vec<Arc<Rule>>,
}

/// The rules for one device. Make it anew when its label or the files change.
pub struct Plan {
    roles: Vec<Own>,
    owner: Vec<Arc<Rule>>,
    late_answers: Arc<[u16]>,
    /// Kinds in the label for which there is no profile. Show it to the owner: no
    /// rules are not the same as nothing noticed.
    pub unknown_kinds: Vec<String>,
}

pub(crate) struct Verdict<'a> {
    pub notices: Vec<Notice<'a>>,
    /// The shipped rule that allows it.
    pub allowed: Option<&'a Rule>,
    /// The owner's file allows it.
    by_owner: bool,
    /// Some rule forbids it, whether or not another one allows it.
    forbidden: bool,
}

impl Plan {
    pub(crate) fn new(
        roles: Vec<(String, Vec<Arc<Rule>>)>,
        owner: Vec<Arc<Rule>>,
        unknown_kinds: Vec<String>,
        late_answers: Arc<[u16]>,
    ) -> Plan {
        let roles = roles
            .into_iter()
            .map(|(kind, rules)| Own { kind, rules })
            .collect();
        Plan {
            roles,
            owner,
            late_answers,
            unknown_kinds,
        }
    }

    /// All rules that hold for the device, the owner's last.
    pub fn rules(&self) -> impl Iterator<Item = &Rule> {
        let shipped = self.roles.iter().flat_map(|r| &r.rules);
        shipped.chain(&self.owner).map(|r| &**r)
    }

    pub(crate) fn judge_contact(&self, c: &Contact, side: Side) -> Verdict<'_> {
        let full = side == Side::Began && c.proof == Proof::Exchanged;
        let strength = if full {
            Strength::Full
        } else {
            Strength::Weaker
        };
        let one = |name: Option<&str>| {
            self.judge(
                |r| r.when.is_about(c, side, name),
                |r| r.broken_by(c, side, name),
                strength,
            )
        };
        // Each name by itself: one that is allowed says nothing about the others.
        let Some((first, more)) = c.names.split_first() else {
            return one(None);
        };
        let mut v = one(Some(first));
        for w in more.iter().map(|n| one(Some(n))) {
            v.allowed = v.allowed.or(w.allowed);
            v.by_owner |= w.by_owner;
            v.forbidden |= w.forbidden;
            for n in w.notices {
                if !v.notices.contains(&n) {
                    v.notices.push(n);
                }
            }
        }
        v
    }

    pub(crate) fn judge_finding(&self, finding: &str, place: Place) -> Verdict<'_> {
        let about = |r: &Rule| matches!(&r.when, When::Finding { name, with } if *name == finding && with.has(place));
        self.judge(about, |r| r.forbids() && about(r), Strength::Weaker)
    }

    fn judge(
        &self,
        about: impl Fn(&Rule) -> bool,
        broken: impl Fn(&Rule) -> bool,
        strength: Strength,
    ) -> Verdict<'_> {
        let mut v = Verdict {
            notices: vec![],
            allowed: None,
            by_owner: false,
            forbidden: false,
        };
        let allows = |r: &&Arc<Rule>| !r.forbids() && about(r);
        for own in &self.roles {
            let mut bad = own.rules.iter().filter(|r| broken(r)).peekable();
            // Where a kind allows something and still forbids it, the one that
            // forbids stands in a layer further down: the loader sees to that.
            if bad.peek().is_none() {
                let may = own.rules.iter().find(allows).map(|r| &**r);
                v.allowed = v.allowed.or(may);
            }
            for r in bad {
                v.forbidden = true;
                if !v.notices.iter().any(|n| n.rule == r.name) {
                    v.notices.push(notice(&own.kind, r, strength));
                }
            }
        }
        if v.allowed.is_some() {
            v.notices.clear();
        }
        for r in self.owner.iter().filter(|r| broken(r)) {
            v.forbidden = true;
            v.notices.push(notice("", r, strength));
        }
        if self.owner.iter().any(|r| allows(&r)) {
            v.by_owner = true;
            v.notices.clear();
        }
        v
    }

    fn count<'a>(v: Verdict<'a>, counts: &mut Counts) -> Vec<Notice<'a>> {
        let place = match (v.notices.is_empty(), v.forbidden, v.by_owner) {
            (false, ..) => &mut counts.noticed,
            (true, false, _) => &mut counts.fits,
            (true, true, true) => &mut counts.allowed_by_owner,
            (true, true, false) => &mut counts.allowed_by_other_kind,
        };
        *place += 1;
        for n in &v.notices {
            match n.strength {
                Strength::Full => counts.notices_full += 1,
                Strength::Weaker => counts.notices_weaker += 1,
            }
        }
        v.notices
    }

    /// Holds one connection against the rules. `its_own` says whether the address
    /// surely was the device's at that time; for one that passes on the traffic of
    /// others, or whose address is disputed, it is not.
    pub fn look(
        &self,
        c: &Contact,
        side: Side,
        its_own: bool,
        counts: &mut Counts,
    ) -> Vec<Notice<'_>> {
        counts.looked_at += 1;
        let place = c.place(side);
        let not = if !its_own {
            &mut counts.address_not_its_own
        } else if !c.direction {
            &mut counts.direction_unknown
        } else if let Some(port) = self.maybe_late(c, side) {
            counts.maybe_a_late_answer.entry(port).or_default()
        } else if place == Place::Nobody {
            &mut counts.no_single_machine
        } else if not_its_doing(c, side) {
            &mut counts.not_answered
        } else {
            let out = Self::count(self.judge_contact(c, side), counts);
            if out.is_empty() && place == Place::Unsure {
                counts.place_unsure += 1;
            }
            return out;
        };
        *not += 1;
        vec![]
    }

    /// The port, if this may be an answer of the device that came late. It is none if the
    /// rules say that nobody asks the device there.
    fn maybe_late(&self, c: &Contact, side: Side) -> Option<u16> {
        let port = c.late_from.filter(|p| self.late_answers.contains(p))?;
        let asked = || self.judge_contact(&c.as_answer(port), Side::Asked);
        (side == Side::Began && asked().notices.is_empty()).then_some(port)
    }

    /// Holds a finding of another detector against the rules, by the name of its
    /// rule. Such a finding counts packets that can be forged, so a notice is never
    /// a full one. What the detector reports stays as it is. If the finding is about
    /// machines inside and outside, `place` is [`Place::Unsure`].
    pub fn look_at_finding(
        &self,
        finding: &str,
        place: Place,
        its_own: bool,
        counts: &mut Counts,
    ) -> Vec<Notice<'_>> {
        counts.looked_at += 1;
        if !its_own {
            counts.address_not_its_own += 1;
            return vec![];
        }
        if place == Place::Nobody {
            counts.no_single_machine += 1;
            return vec![];
        }
        Self::count(self.judge_finding(finding, place), counts)
    }
}

pub(crate) fn not_its_doing(c: &Contact, side: Side) -> bool {
    side == Side::Asked && c.proof == Proof::Unanswered
}

fn notice<'a>(kind: &'a str, r: &'a Rule, strength: Strength) -> Notice<'a> {
    Notice {
        rule: &r.name,
        kind,
        reason: &r.reason,
        source: r.source.from,
        link: r.source.link.as_deref(),
        strength,
    }
}

impl Role {
    /// As in the files: small letters, and `-` for a space.
    pub(crate) fn plain(&self) -> Role {
        let p = |s: &Option<String>| s.as_deref().map(plain).filter(|s| !s.is_empty());
        Role {
            kind: plain(&self.kind),
            maker: p(&self.maker),
            model: p(&self.model),
        }
    }
}
