//! What the page "What needs attention" shows: who is above Quiet, why, and what is not
//! being looked at. As with the devices, hushwatch-index shows it, and the engine calls
//! there. Read only: nothing comes back but whether it was taken.
//!
//! Nothing here is a number about a host. It gets the signs that stand, each with its times,
//! and one fixed text for each kind of sign, see [`words`].

use crate::config::Config;
use crate::index::Client;
use crate::reflex::{Attention, REPORTED, Raised, name_of};
use crate::watch::Packets;
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::thread::sleep;
use std::time::{Duration, Instant};
use tw_event::clean;
use tw_reflex::{Channel, Evidence, Level, Sign};

const PATH: &str = "/_hushwatch/attention/report";
/// How often all of it is handed over.
const CALL: Duration = Duration::from_secs(5);
/// How often it looks whether the engine stops.
const LOOK: Duration = Duration::from_millis(250);
/// After an index that knows no such page, or does not let the engine report.
const REFUSED: Duration = Duration::from_secs(60);
/// How often the states of the detectors are asked for. Some count a lot for it.
pub const STATES: Duration = Duration::from_secs(60);
/// Bytes that the hosts may have. More are left out and counted.
const MOST: usize = 512 << 10;
/// Longest text of an event, and most sources of one sign.
const TEXT: usize = 240;
const SOURCES: usize = 10;
/// Most devices that are named for one address, and most sources in one doubt.
const OWNERS: usize = 4;
const NAMES: usize = 20;

/// What we say about a kind of sign. Fixed, whatever the event was.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Words {
    /// What was seen.
    pub title: &'static str,
    /// What an ordinary cause may be, and what to look at first.
    pub first: &'static str,
}

/// There is no arm for "all others", so a new sign does not compile without its text.
pub fn words(e: Evidence) -> Words {
    let (title, first) = match e {
        Evidence::PlantedLogin => (
            "It tried to log in at a decoy with a planted name",
            "The name was put somewhere for an intruder to find. If you tried it out yourself, that is the cause. If not, find out who was behind this address at that time, and where that name was hidden.",
        ),
        Evidence::Vote(Channel::Decoy) => (
            "It used a service of a decoy",
            "Nobody needs a decoy for anything, but a scanner that you started may use one, or somebody who is curious. Find out what was behind this address at that time.",
        ),
        Evidence::Vote(Channel::Signature) => (
            "A known pattern of an attack, or something on a list of known bad marks, in a connection that was answered",
            "Patterns and lists are wrong at times, and whoever has this address may be the one that was attacked. Look at the name of the pattern, install the updates of your device, and check what ran on it.",
        ),
        Evidence::Vote(Channel::Log) => (
            "A machine reported failed logins to many accounts from here",
            "A program with an old password may do that. Look on the machine that reported it which accounts were tried, and whether a login worked afterwards.",
        ),
        Evidence::Sign(s) => match s {
            Sign::HostSweep => (
                "It asked many other addresses in a short time",
                "A network scanner may do that, or a program that looks for printers and speakers. Check whether such a program ran on it.",
            ),
            Sign::PortSweep => (
                "It tried many ports of one address",
                "A network scanner or a monitoring program may do that. Check whether somebody started one.",
            ),
            Sign::DecoyTouched => (
                "Packets were sent to a decoy",
                "A program that searches the whole network may do that. Check what was searching from this address at that time.",
            ),
            Sign::Spraying => (
                "Failed logins to many accounts",
                "A program with an old password may do that, or many people behind one address. Check which accounts were tried, and whether a login worked afterwards.",
            ),
            Sign::Canary => (
                "A canary was touched",
                "A canary is a trap that nobody needs for anything. A backup, a scanner or you yourself may have touched it. Check who was behind this address at that time.",
            ),
            Sign::DeviceReturned => (
                "It is back after a long time",
                "It may have been switched off, put away or lent. Check whether somebody took it into use again.",
            ),
            Sign::DeviceConflict => (
                "Two devices use one address, or one passes on the traffic of others",
                "A new router, a network extender or an address that was set by hand may be the cause. Check whether you changed something of that kind.",
            ),
            Sign::SignatureSeen => (
                "A known pattern, or something on a list of known bad marks, was seen in its traffic",
                "Such patterns fit harmless traffic, too, and whoever has this address may be the target and not the cause. Look for the name of the pattern in the reports about this address, and whether it fits what was done at that time.",
            ),
            Sign::Stuffing => (
                "Failed logins to one account from many places",
                "One old password on several devices may be the cause. Check whose account it is, and whether a login worked afterwards.",
            ),
            Sign::LateEvents => (
                "Records came too late to be judged",
                "A wrong clock or a sensor that fell behind may be the cause, but connections may also have been held open to hide a scan. Check the clocks, the sources at the end of this page, and the reports about this address.",
            ),
            Sign::NewDevice => (
                "It is new on the network",
                "It may be a visitor, something you bought, or a phone that changed its address. Look at it in the list of devices, and confirm it there if you know it.",
            ),
            Sign::NewContact => (
                "It reached another device in the home for the first time",
                "A new program or a changed setting may be the cause. Check whether these two have anything to do with each other.",
            ),
            Sign::NewService => (
                "It answers on a port where it did not before",
                "An update or a new program may have opened it. Check what was installed or switched on.",
            ),
            Sign::NewDestination => (
                "It asked for a name that it never asked for before",
                "This is only told of devices with a single purpose. An update by its maker may be the cause. Check whether the name fits the maker.",
            ),
            Sign::RegularContact => (
                "It calls somebody at regular times",
                "Updates, messages and clocks do that, too. Check whether you know whom it calls.",
            ),
            Sign::SlowUpload => (
                "It sends out more than it used to",
                "A new backup, a camera or a shared folder may be the cause. Check what on it sends data out.",
            ),
            Sign::HabitChanged => (
                "It is not used as it was before",
                "Holidays, a new use or an update may be the cause. Check whether you know what changed.",
            ),
            Sign::Absence => (
                "Something that was always there is missing",
                "It may be switched off, or a backup or a sensor may have stopped. Check whether it is on, and the sources at the end of this page.",
            ),
        },
    };
    Words { title, first }
}

/// A device that had an address, as the record of devices says.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Owner {
    pub mac: String,
    /// It passes on the traffic of others, so it may have been one of those.
    pub behind: bool,
    /// It had more addresses at that time than are kept, and nothing says that this is one.
    pub unsure: bool,
}

/// All that may have had an address at any time between two. None if nobody knows.
pub type Had<'a> = &'a dyn Fn(IpAddr, i64, i64) -> Vec<Owner>;

fn ms(micros: i64) -> i64 {
    micros.div_euclid(1000)
}

fn owners(all: &[Owner]) -> Value {
    let one = |o: &Owner| json!({"mac": o.mac, "behind": o.behind, "unsure": o.unsure});
    all.iter().take(OWNERS).map(one).collect()
}

/// Evidence belongs to whoever had the address then, and not to whoever has it now. So a host
/// only has a `device` if the record says that it was one and the same from the first of all
/// signs until now. Otherwise each sign says who `had` the address at its time, and whether
/// that is known for `all` of it, and the host who has it `now`.
fn host(r: &Raised, had: Had, wall: i64, used: &mut BTreeSet<Evidence>) -> Value {
    let now = had(r.who, wall, wall);
    // Of one outside the record may have seen only the router: a stranger with an IPv6
    // address comes with the hardware address of that, and looks like one of the home.
    let mut same = r.inside && now.len() == 1;
    let signs = r.reasons.iter().map(|x| {
        let from = x.about.unwrap_or(x.since).min(x.since);
        let then = had(r.who, from, x.last);
        let known = |t| !had(r.who, t, t).is_empty();
        let all = known(from) && known(x.last);
        same &= all && then == now;
        used.extend(Evidence::from_name(&x.sign));
        let mut v = json!({"name": clean(&x.sign, 64), "vote": x.vote, "since": ms(x.since),
            "last": ms(x.last), "until": ms(x.until)});
        // The rule is no news of its own, but a word to search the reports for.
        match x.what.strip_prefix(REPORTED) {
            Some(rule) => v["report"] = clean(rule, 64).into(),
            None => v["what"] = clean(&x.what, TEXT).into(),
        }
        let sources = x.sources.iter().take(SOURCES);
        v["sources"] = sources.map(|s| clean(s, 64)).collect();
        v["more_sources"] = x.sources.len().saturating_sub(SOURCES).into();
        v["had"] = json!({"by": owners(&then), "more": then.len().saturating_sub(OWNERS),
            "all": all});
        v
    });
    let signs: Vec<Value> = signs.collect();
    let mut v = json!({"address": r.who, "inside": r.inside, "level": name_of(r.level),
        "since": r.since.map(ms), "signs": signs,
        "now": {"by": owners(&now), "more": now.len().saturating_sub(OWNERS)}});
    if same {
        v["device"] = owners(&now)[0].take();
    }
    v
}

/// What takes away from "nothing needs attention", by name, for the page and for the mark at
/// the links to it. Both only show it: what is worth a doubt is decided here.
pub fn doubts(
    set: &Set,
    sources: &Value,
    packets: &[(String, Packets)],
    reading: bool,
    a: &Attention,
) -> Vec<Value> {
    let mut out = vec![];
    let mut say = |yes: bool, why: &str| {
        if yes {
            out.push(json!({"why": why}));
        }
    };
    let none = Map::new();
    let sources = sources.as_object().unwrap_or(&none);
    say(reading, "reading");
    say(sources.is_empty(), "no_sources");
    for kind in ["connections", "signatures"] {
        say(set.without.contains(&kind), &format!("no_{kind}"));
    }
    say(a.votes_lost, "votes_lost");
    say(a.placeless > 0, "placeless");
    say(a.full.contains(&true), "full");
    let mut tell = |why: &str, all: Vec<String>| {
        if !all.is_empty() {
            let names = all.iter().take(NAMES).map(|n| clean(n, TEXT));
            out.push(json!({"why": why, "sources": names.collect::<Vec<_>>(),
                "more": all.len().saturating_sub(NAMES)}));
        }
    };
    let mut name = |why: &str, fits: &dyn Fn(&Value) -> bool| {
        let all = sources.iter().filter(|(_, s)| fits(s));
        tell(why, all.map(|(n, _)| n.clone()).collect());
    };
    // One that may be silent forever says nothing by that.
    name("never_heard", &|s| {
        s["state"] == "never_heard" && !s["limit_secs"].is_null()
    });
    name("silent", &|s| s["state"] == "silent");
    // The report comes some time after the engine was started. It may have fallen silent
    // while no engine ran.
    let overdue = |s: &Value| {
        s["limit_secs"].is_u64() && s["silent_secs"].as_u64() > s["limit_secs"].as_u64()
    };
    name("overdue", &|s| s["state"] == "heard" && overdue(s));
    // Of the others nothing more need be said. These write on, and that is all they do.
    let heard = |s: &Value| s["state"] == "heard" && !overdue(s);
    let nothing = sources.iter().filter(|(_, s)| heard(s)).flat_map(|(n, s)| {
        let all = s["nothing_from"].as_array().into_iter().flatten();
        all.filter_map(move |p| Some(format!("{n}: {}", p.as_str()?)))
    });
    tell("nothing_from", nothing.collect());
    for (why, what) in [("deaf", Packets::None), ("no_word", Packets::Unknown)] {
        let all = packets.iter().filter(|(_, p)| *p == what).map(|(n, _)| n);
        let all: BTreeSet<_> = all
            .filter(|n| sources.get(*n).is_some_and(heard))
            .cloned()
            .collect();
        tell(why, all.into_iter().collect());
    }
    out
}

/// What the page gets if reflex is switched on. `more` is what it shows beside the hosts.
pub fn view(a: &Attention, had: Had, more: Map<String, Value>, wall: i64) -> Value {
    within(a, had, more, wall, MOST)
}

fn within(a: &Attention, had: Had, more: Map<String, Value>, wall: i64, most: usize) -> Value {
    let (mut hosts, mut used) = (vec![], BTreeSet::new());
    let [mut act, mut watch] = a.left_out;
    let mut bytes = 0;
    for r in &a.hosts {
        let v = host(r, had, wall, &mut used);
        bytes += v.to_string().len();
        if bytes <= most {
            hosts.push(v);
        } else if r.level == Level::Act {
            act += 1;
        } else {
            watch += 1;
        }
    }
    let texts = used.into_iter().map(|e| {
        let w = words(e);
        (e.name(), json!({"title": w.title, "first": w.first}))
    });
    let mut v = json!({
        "reflex": "on",
        "made": ms(wall),
        "hosts": hosts,
        "left_out": {"act": act, "watch": watch},
        "full": {"inside": a.full[0], "outside": a.full[1]},
        "votes_lost": a.votes_lost,
        "placeless": a.placeless,
        "signs": texts.collect::<BTreeMap<_, _>>(),
    });
    for (k, x) in more {
        v[k] = x;
    }
    v
}

/// What the page gets if reflex is switched off.
pub fn off(wall: i64) -> Value {
    json!({"reflex": "off", "made": ms(wall), "hosts": []})
}

/// What the settings say about what is looked at. It does not change while the engine runs.
#[derive(Clone, Debug)]
pub struct Set {
    /// Evidence for which there is no input at all.
    pub without: Vec<&'static str>,
    /// Inputs where a capture tool says how many packets it saw, each with its source and
    /// how long it may be silent.
    counters: Vec<(usize, String, Duration)>,
    pub guests: bool,
    pub ignored: usize,
    pub reports: bool,
    pub absence: bool,
    pub slow: bool,
}

impl Set {
    pub fn new(c: &Config) -> Set {
        // One that may be silent by its settings, as those for a demo are, is no promise that
        // anything is looked at.
        let real = || c.inputs.iter().filter(|i| i.silent_secs != Some(0));
        let any = |f: &[&str]| real().any(|i| f.contains(&&*i.format));
        // Alerts of Wazuh count as signatures only if the settings name its rules.
        let wazuh = !c.rules.signatures.wazuh_rules.is_empty();
        let there = [
            ("connections", any(&["zeek-conn", "flowlanes"])),
            (
                "signatures",
                any(&["suricata-eve"]) || wazuh && any(&["wazuh-alerts"]),
            ),
            ("decoys", any(&["opencanary", "decoys"])),
            ("logs", any(&["wazuh-alerts"])),
        ];
        let without = there.iter().filter(|x| !x.1).map(|x| x.0);
        let counters = c.inputs.iter().enumerate().filter_map(|(n, i)| {
            let limit = i.silent_after().filter(|_| i.counts_packets())?;
            Some((n, i.source_name(), limit))
        });
        let d = &c.devices;
        Set {
            counters: counters.collect(),
            without: without.collect(),
            guests: !(d.guest_networks.is_empty() && d.guest_vlans.is_empty()),
            ignored: c.rules.ignore_sources.len(),
            reports: d.reports,
            absence: c.absence.enabled,
            slow: c.slow.enabled,
        }
    }

    /// Whether packets arrive at the capture tools, by their source.
    pub fn packets(&self, of: impl Fn(usize, Duration) -> Packets) -> Vec<(String, Packets)> {
        let all = self.counters.iter();
        all.map(|(i, name, limit)| (name.clone(), of(*i, *limit)))
            .collect()
    }
}

/// The state of a detector in a word, from the numbers it has for the status. `None` is one
/// that is switched off.
pub fn states(
    set: &Set,
    [devices, absence, rhythms, habits, lists, profiles]: [Option<Value>; 6],
) -> Vec<Value> {
    let one = |name: &str, state: &str| json!({"name": name, "state": state});
    let learning = |name, n: u64| match n {
        0 => one(name, "on"),
        n => json!({"name": name, "state": "learning", "learning": n}),
    };
    let n = |v: &Value| v.as_u64().unwrap_or(0);
    let mut out: Vec<Value> = set.without.iter().map(|x| one(x, "none")).collect();
    out.push(match &devices {
        None => one("devices", "off"),
        Some(_) if !set.reports => one("devices", "off"),
        Some(v) => learning("devices", n(&v["reports"]["learning"])),
    });
    let waits = |v: &Value| !v["waits_for"].is_null();
    out.push(match &absence {
        None => one("absence", "off"),
        // One part of the engine does both, and is there for either.
        Some(_) if !set.absence => one("absence", "off"),
        Some(v) if waits(v) => one("absence", "waits"),
        Some(v) => {
            let all = v["watched"].as_object().into_iter().flatten();
            learning("absence", all.map(|(_, x)| n(&x["learning"])).sum())
        }
    });
    out.push(match &absence {
        Some(v) if set.slow && waits(v) => one("uploads", "waits"),
        Some(v) if set.slow => learning("uploads", n(&v["uploads"]["learning"])),
        _ => one("uploads", "off"),
    });
    out.push(match &rhythms {
        None => one("rhythms", "off"),
        Some(v) if v["learning"] == true => one("rhythms", "learning"),
        Some(_) => one("rhythms", "on"),
    });
    out.push(match &habits {
        None => one("habits", "off"),
        Some(v) if waits(v) => one("habits", "waits"),
        Some(v) => learning("habits", n(&v["last_day"]["learning"])),
    });
    out.push(match &lists {
        None => one("lists", "off"),
        Some(v) => {
            let all = v["lists"].as_array().into_iter().flatten();
            let bad = |l: &&Value| !matches!(l["state"].as_str(), Some("good" | "empty"));
            match all.filter(bad).count() {
                0 => one("lists", "on"),
                k => json!({"name": "lists", "state": "trouble", "lists": k}),
            }
        }
    });
    out.push(match &profiles {
        None => one("profiles", "off"),
        Some(v) if v == "on" => one("profiles", "on"),
        Some(_) => one("profiles", "trouble"),
    });
    out
}

/// Runs until `stop`. `make` gives what is to be handed over.
pub fn run(client: &Client, mut make: impl FnMut() -> Value, stop: &AtomicBool) {
    let mut complained = false;
    while !stop.load(Relaxed) {
        let (wait, why) = match client.ask(false, PATH, &make().to_string()) {
            Ok((200, _)) => (CALL, None),
            Ok((s, _)) if s < 500 => (REFUSED, Some(format!("it answers {s}"))),
            Ok((s, _)) => (CALL * 2, Some(format!("it answers {s}"))),
            Err(e) => (CALL * 2, Some(e)),
        };
        if let (Some(why), false) = (&why, complained) {
            eprintln!(
                "hushwatch-engine: the index does not take what its page about attention shows: {why}"
            );
        }
        complained = why.is_some();
        let until = Instant::now() + wait;
        while Instant::now() < until && !stop.load(Relaxed) {
            sleep(LOOK);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reflex::Reason;

    /// The list in `tw-reflex` grows by itself, and a sign without a text of its own must
    /// not get by.
    #[test]
    fn every_sign_has_words_of_its_own() {
        let mut titles = BTreeSet::new();
        for e in Evidence::all() {
            let Words { title, first } = words(e);
            assert!(titles.insert(title), "{title}");
            assert!((10..=120).contains(&title.len()), "{title}");
            assert!((40..=300).contains(&first.len()), "{first}");
            // Both an ordinary cause and what to do, and no number that looks like a grade.
            let causes = [
                "may ",
                "might ",
                " do that",
                "that is the cause",
                "at times",
            ];
            assert!(causes.iter().any(|c| first.contains(c)), "{first}");
            let does = ["Check ", "Look ", "ind out "];
            assert!(does.iter().any(|c| first.contains(c)), "{first}");
            for t in [title, first] {
                assert!(!t.contains(|c: char| c.is_ascii_digit() || c == '%'), "{t}");
                assert!(t.is_ascii() && !t.contains('_'), "{t}");
            }
        }
        assert_eq!(titles.len(), Evidence::all().count());
        assert!(titles.len() > Sign::ALL.len());
    }

    fn raised(n: u8, level: Level, what: &str) -> Raised {
        let r = json!({"sign": "decoy_touched", "vote": false, "since": 1_000, "last": 2_000,
            "until": 3_000, "what": what, "id": null, "sources": ["decoys"]});
        let reason: Reason = serde_json::from_value(r).unwrap();
        Raised {
            who: IpAddr::from([192, 0, 2, n]),
            inside: true,
            level,
            since: Some(5_000),
            reasons: vec![reason],
        }
    }

    const NOBODY: Had = &|_, _, _| vec![];

    fn all(hosts: Vec<Raised>) -> Attention {
        Attention {
            hosts,
            left_out: [1, 2],
            ..Attention::default()
        }
    }

    #[test]
    fn what_is_too_large_is_left_out_and_counted() {
        let long = "<b>\u{202e}\n\"".repeat(1000);
        let mut hosts = vec![raised(1, Level::Act, &long)];
        hosts.extend((2..=9).map(|n| raised(n, Level::Watch, &long)));
        let a = all(hosts);
        let v = view(&a, NOBODY, Map::new(), 0);
        assert_eq!(v["hosts"].as_array().unwrap().len(), 9);
        assert_eq!(v["left_out"], json!({"act": 1, "watch": 2}));
        let what = v["hosts"][0]["signs"][0]["what"].as_str().unwrap();
        assert!(what.len() <= TEXT + 3 && !what.contains(['\n', '\u{202e}']));
        let one = v["hosts"][1].to_string().len();
        let v = within(&a, NOBODY, Map::new(), 0, 3 * one);
        let shown = v["hosts"].as_array().unwrap();
        assert_eq!((shown.len(), &shown[0]["level"]), (3, &json!("act")));
        assert_eq!(v["left_out"], json!({"act": 1, "watch": 8}));
        let v = within(&a, NOBODY, Map::new(), 0, 0);
        assert_eq!(v["left_out"], json!({"act": 2, "watch": 10}));
    }

    #[test]
    fn a_host_comes_with_its_times_and_the_words() {
        let mut x = raised(1, Level::Watch, "reported as host_sweep");
        x.reasons[0].sources = (0..12).map(|n| format!("s{n:02}")).collect();
        let a = all(vec![x]);
        let more = json!({"reading": true}).as_object().cloned().unwrap();
        let v = view(&a, NOBODY, more, 7_000);
        let h = &v["hosts"];
        let sign = &h[0]["signs"][0];
        assert_eq!((&v["made"], &h[0]["since"]), (&json!(7), &json!(5)));
        assert_eq!(
            (&sign["since"], &sign["last"], &sign["until"]),
            (&json!(1), &json!(2), &json!(3))
        );
        assert_eq!(
            (&sign["report"], &sign["what"]),
            (&json!("host_sweep"), &Value::Null)
        );
        let n = sign["sources"].as_array().unwrap().len();
        assert_eq!((n, &sign["more_sources"]), (SOURCES, &json!(2)));
        let words = v["signs"].as_object().unwrap();
        assert_eq!(words.keys().collect::<Vec<_>>(), ["decoy_touched"]);
        assert_eq!(v["reading"], true);
    }

    /// Evidence is of whoever had the address then. `then` has the periods of each device.
    #[test]
    fn a_device_is_only_named_if_it_was_the_same_one_all_the_time() {
        let of = |n: u8, behind| Owner {
            mac: format!("00:00:5e:00:53:{n:02x}"),
            behind,
            unsure: n == 8,
        };
        let see = |x: Raised, periods: &[(u8, i64, i64)]| {
            let had = |_: IpAddr, from: i64, to: i64| {
                let all = periods.iter().filter(|p| p.1 <= to && p.2 >= from);
                all.map(|p| of(p.0, p.0 == 9)).collect()
            };
            view(&all(vec![x]), &had, Map::new(), 7_000)["hosts"][0].take()
        };
        // Seen from 1000 to 2000, and it is 7000 now.
        let sign = || raised(1, Level::Watch, "x");
        let macs = |v: &Value| -> Vec<u64> {
            let all = v["by"].as_array().unwrap().iter();
            let last = |v: &Value| v["mac"].as_str().unwrap()[15..].parse().unwrap();
            all.map(last).collect()
        };
        let look = |h: &Value| {
            let had = &h["signs"][0]["had"];
            let all = had["all"].as_bool().unwrap();
            (macs(had), all, macs(&h["now"]), h["device"].clone())
        };
        let own = |n: u8| json!({"mac": of(n, false).mac, "behind": n == 9, "unsure": false});
        let none = Value::Null;

        let h = see(sign(), &[(5, 0, 9_000)]);
        assert_eq!(look(&h), (vec![5], true, vec![5], own(5)));
        let h = see(sign(), &[(9, 0, 9_000)]);
        assert_eq!(look(&h).3, own(9));
        // One outside may be a stranger that the record saw with the router's address.
        let mut far = sign();
        far.inside = false;
        let h = see(far, &[(5, 0, 9_000)]);
        assert_eq!(look(&h), (vec![5], true, vec![5], none.clone()));
        // One of which not all addresses are known may have had it, too.
        let h = see(sign(), &[(5, 0, 9_000), (8, 1_000, 2_000)]);
        assert_eq!(look(&h), (vec![5, 8], true, vec![5], none.clone()));
        assert_eq!(h["now"]["by"][0]["unsure"], false);
        assert_eq!(h["signs"][0]["had"]["by"][1]["unsure"], true);
        // Somebody else has it by now, or nobody.
        let h = see(sign(), &[(5, 0, 3_000), (6, 4_000, 9_000)]);
        assert_eq!(look(&h), (vec![5], true, vec![6], none.clone()));
        let h = see(sign(), &[(5, 0, 3_000)]);
        assert_eq!(look(&h), (vec![5], true, vec![], none.clone()));
        // It got the address after the sign, or while it went on.
        let h = see(sign(), &[(6, 4_000, 9_000)]);
        assert_eq!(look(&h), (vec![], false, vec![6], none.clone()));
        let h = see(sign(), &[(6, 1_500, 9_000)]);
        assert_eq!(look(&h), (vec![6], false, vec![6], none.clone()));
        // A second one joined, and it does not help that it is gone again.
        let h = see(sign(), &[(5, 0, 9_000), (6, 1_400, 1_600)]);
        assert_eq!(look(&h), (vec![5, 6], true, vec![5], none.clone()));
        // A second sign that is of somebody else: each says whose it was.
        let mut two = sign();
        let mut other = two.reasons[0].clone();
        (other.sign, other.since, other.last) = ("canary".into(), 5_000, 6_000);
        two.reasons.push(other);
        let h = see(two, &[(5, 0, 3_000), (6, 4_000, 9_000)]);
        let had = |n: usize| macs(&h["signs"][n]["had"]);
        assert_eq!((had(0), had(1)), (vec![5], vec![6]));
        assert_eq!(h["device"], none);
        // A report that came late is about the time before it.
        let mut late = sign();
        late.reasons[0].about = Some(100);
        let h = see(late, &[(5, 0, 500), (6, 600, 9_000)]);
        assert_eq!(look(&h), (vec![5, 6], true, vec![6], none.clone()));
        // Not more than fit, and the rest is counted.
        let many: Vec<_> = (1..=7).map(|n| (n, 0, 9_000)).collect();
        let h = see(sign(), &many);
        assert_eq!(macs(&h["now"]).len(), OWNERS);
        assert_eq!(h["signs"][0]["had"]["more"], 3);
        assert_eq!(h["device"], none);
    }

    fn why(all: &[Value]) -> Vec<String> {
        let one = |d: &Value| {
            let names = d["sources"].as_array().into_iter().flatten();
            let names: Vec<_> = names.map(|n| n.as_str().unwrap()).collect();
            format!("{} {}", d["why"].as_str().unwrap(), names.join(","))
        };
        let all = all.iter().map(one).map(|s| s.trim().to_string());
        all.collect()
    }

    fn set(inputs: &str) -> Set {
        Set::new(&config(inputs))
    }

    fn config(more: &str) -> Config {
        let d = tempfile::tempdir().unwrap();
        let p = |n: &str| d.path().join(n).display().to_string();
        std::fs::write(p("s"), "x").unwrap();
        let toml = format!(
            "state = '{}'\n[index]\nurl = 'https://localhost:1'\nuser = 'e'\npassword_file = '{}'\nca_file = '{}'\n{more}",
            p("state"),
            p("s"),
            p("s")
        );
        std::fs::write(p("c.toml"), toml).unwrap();
        Config::read(&d.path().join("c.toml")).unwrap_or_else(|e| panic!("{e}"))
    }

    fn sources(c: &Config, heard: &[(&str, i64)]) -> Value {
        // As the engine does it, with what it heard before it was started.
        let mut v = crate::watch::Watch::new(
            &c.inputs,
            Duration::from_secs(300),
            Default::default(),
            Instant::now(),
        )
        .status(0);
        for (name, secs) in heard {
            v[name]["state"] = "heard".into();
            v[name]["silent_secs"] = (*secs).into();
        }
        v
    }

    #[test]
    fn a_source_that_should_be_heard_and_never_was_is_a_doubt() {
        let c = config(
            "[[input]]\npath='/c'\nformat='zeek-conn'\nsource='sensor'
             [[input]]\npath='/s'\nformat='suricata-eve'
             [[input]]\npath='/d'\nformat='decoys'\nsource='decoy'
             [[input]]\npath='/demo'\nformat='opencanary'\nsilent_secs=0\n",
        );
        let set = Set::new(&c);
        let of = |heard: &[(&str, i64)]| {
            why(&doubts(
                &set,
                &sources(&c, heard),
                &[],
                false,
                &Attention::default(),
            ))
        };
        assert_eq!(of(&[]), ["never_heard /s,sensor"]);
        assert_eq!(of(&[("sensor", 10)]), ["never_heard /s"]);
        // A decoy that nobody touched is none.
        assert_eq!(of(&[("sensor", 900), ("/s", 300)]), Vec::<String>::new());
        // Silent since before the engine was started, and there is no report of it yet.
        let late = of(&[("sensor", 901), ("/s", 259_200)]);
        assert_eq!(late, ["overdue /s,sensor"]);
        let mut v = sources(&c, &[("sensor", 1000), ("/s", 1)]);
        v["sensor"]["state"] = "silent".into();
        let all = doubts(&set, &v, &[], false, &Attention::default());
        assert_eq!(why(&all), ["silent sensor"]);
    }

    #[test]
    fn a_source_that_writes_may_still_hear_nothing() {
        let c = config(
            "[[input]]\npath='/c'\nformat='zeek-conn'\nsource='zeek'
             [[input]]\npath='/s'\nformat='zeek-stats'\nsource='zeek'
             [[input]]\npath='/h'\nformat='zeek-http'\nsource='zeek'
             [[input]]\npath='/e'\nformat='suricata-eve'\nsilent_secs=60
             [[input]]\npath='/demo'\nformat='suricata-eve'\nsilent_secs=0\n",
        );
        let set = Set::new(&c);
        let limits: Vec<_> = set.counters.iter().map(|x| (x.0, x.2.as_secs())).collect();
        assert_eq!(limits, [(1, 900), (3, 60)]);
        let of = |v: &Value, zeek, eve| {
            let all = set.packets(|i, _| if i == 1 { zeek } else { eve });
            why(&doubts(&set, v, &all, false, &Attention::default()))
        };
        use Packets::{Arrive, None as Deaf, Unknown};
        let mut v = sources(&c, &[("zeek", 1), ("/e", 1)]);
        assert_eq!(of(&v, Arrive, Arrive), Vec::<String>::new());
        assert_eq!(of(&v, Arrive, Deaf), ["deaf /e"]);
        assert_eq!(of(&v, Deaf, Unknown), ["deaf zeek", "no_word /e"]);
        v["zeek"]["nothing_from"] = json!(["/c"]);
        assert_eq!(of(&v, Arrive, Arrive), ["nothing_from zeek: /c"]);
        // One that is silent or was never heard is told as that and no more.
        v["zeek"]["state"] = "silent".into();
        v["/e"]["silent_secs"] = 61.into();
        assert_eq!(of(&v, Deaf, Unknown), ["silent zeek", "overdue /e"]);
    }

    #[test]
    fn whatever_was_left_out_or_not_read_is_a_doubt() {
        let c = config("[[input]]\npath='/d'\nformat='decoys'\n");
        let heard = sources(&c, &[("/d", 1)]);
        let a = Attention {
            votes_lost: true,
            placeless: 1,
            full: [false, true],
            ..Attention::default()
        };
        let want = [
            "reading",
            "no_connections",
            "no_signatures",
            "votes_lost",
            "placeless",
            "full",
        ];
        assert_eq!(why(&doubts(&Set::new(&c), &heard, &[], true, &a)), want);
        let set = Set {
            without: vec!["decoys", "logs"],
            ..Set::new(&c)
        };
        let calm = Attention::default();
        assert!(doubts(&set, &heard, &[], false, &calm).is_empty());
        let nothing = doubts(&set, &json!({}), &[], false, &calm);
        assert_eq!(why(&nothing), ["no_sources"]);
        let packets = [("zeek".to_string(), Packets::Unknown)];
        let nothing = doubts(&set, &json!({}), &packets, false, &calm);
        assert_eq!(why(&nothing), ["no_sources"]);
    }

    /// The settings that we ship have inputs for a demo, which are no promise of anything.
    #[test]
    fn an_input_for_a_demo_is_no_input() {
        let file = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../deploy/engine/engine.toml"
        );
        let text = std::fs::read_to_string(file).unwrap();
        let inputs = |keep: &dyn Fn(&str) -> bool| {
            let all = text.split("\n[[input]]\n").skip(1);
            let own = all.map(|p| p.split("\n[").next().unwrap());
            let own = own.filter(|p| keep(p)).map(|p| format!("[[input]]\n{p}\n"));
            own.collect::<String>()
        };
        let demo = |p: &str| p.contains("\"/demo/");
        assert_eq!(text.matches("\npath = \"/demo/").count(), 3);
        let rules = "[rules.signatures]\nwazuh_rules = ['100100']\n";
        let all = set(&(inputs(&|_| true) + rules));
        assert_eq!(all.without, ["decoys"]);
        let only = set(&(inputs(&demo) + rules));
        assert_eq!(
            only.without,
            ["connections", "signatures", "decoys", "logs"]
        );
        // The whole file as it is shipped, before any sensor was ever heard.
        let d = tempfile::tempdir().unwrap();
        let p = |n: &str| d.path().join(n).display().to_string();
        std::fs::write(p("s"), "x").unwrap();
        let own = text
            .replace("/run/secrets/engine_password", &p("s"))
            .replace("/run/secrets/ca", &p("s"));
        std::fs::write(p("c.toml"), own).unwrap();
        let c = Config::read(&d.path().join("c.toml")).unwrap_or_else(|e| panic!("{e}"));
        let v = sources(&c, &[]);
        let all = why(&doubts(
            &Set::new(&c),
            &v,
            &[],
            false,
            &Attention::default(),
        ));
        assert_eq!(
            all,
            ["never_heard flowlanes,sensor-suricata,sensor-zeek,wazuh"]
        );
        // Alerts of Wazuh are signatures only if its rules are named.
        let wazuh = "[[input]]\npath='/w'\nformat='wazuh-alerts'\n";
        assert_eq!(set(wazuh).without, ["connections", "signatures", "decoys"]);
        let wazuh = set(&(wazuh.to_string() + rules));
        assert_eq!(wazuh.without, ["connections", "decoys"]);
    }

    #[test]
    fn one_part_does_two_things_and_each_can_be_off() {
        let v = json!({"waits_for": null, "watched": {}, "uploads": {"learning": 0}});
        let of = |absence: bool, slow: bool| {
            let c = config(&format!(
                "[[input]]\npath='/d'\nformat='decoys'\n[absence]\nenabled = {absence}\n[slow]\nenabled = {slow}\n"
            ));
            let all = [None, Some(v.clone()), None, None, None, None];
            let all = states(&Set::new(&c), all);
            let state = |n: &str| {
                let x = all.iter().find(|x| x["name"] == n).unwrap();
                x["state"].as_str().unwrap().to_string()
            };
            [state("absence"), state("uploads")]
        };
        assert_eq!(of(true, true), ["on", "on"]);
        assert_eq!(of(false, true), ["off", "on"]);
        assert_eq!(of(true, false), ["on", "off"]);
    }

    #[test]
    fn a_detector_that_is_off_or_learns_is_named() {
        let mut set = Set {
            counters: vec![],
            without: vec!["decoys"],
            guests: false,
            ignored: 0,
            reports: true,
            absence: true,
            slow: true,
        };
        let of = |all: Vec<Value>| -> Vec<String> {
            let one = |v: &Value| {
                let s = |k: &str| v[k].as_str().unwrap().to_string();
                s("name") + " " + &s("state")
            };
            all.iter().map(one).collect()
        };
        let none = states(&set, [const { None }; 6]);
        let off = [
            "devices", "absence", "uploads", "rhythms", "habits", "lists", "profiles",
        ];
        let mut want = vec!["decoys none".to_string()];
        want.extend(off.map(|x| format!("{x} off")));
        assert_eq!(of(none), want);

        let devices = |n: u64| json!({"reports": {"learning": n}});
        let absence = |wait: Value, n: u64| {
            json!({"waits_for": wait, "watched": {"a": {"learning": n}, "b": {"learning": 1}},
                "uploads": {"learning": 0}})
        };
        let lists = |s: &str| json!({"lists": [{"state": "good"}, {"state": s}]});
        let learning = states(
            &set,
            [
                Some(devices(3)),
                Some(absence(Value::Null, 4)),
                Some(json!({"learning": true})),
                Some(json!({"waits_for": null, "last_day": {"learning": 2}})),
                Some(lists("too_old")),
                Some("failed".into()),
            ],
        );
        assert_eq!(
            (&learning[1]["learning"], &learning[2]["learning"]),
            (&json!(3), &json!(5))
        );
        assert_eq!(learning[6]["lists"], 1);
        assert_eq!(
            of(learning)[1..],
            [
                "devices learning",
                "absence learning",
                "uploads on",
                "rhythms learning",
                "habits learning",
                "lists trouble",
                "profiles trouble"
            ]
        );
        set.reports = false;
        let other = states(
            &set,
            [
                Some(devices(0)),
                Some(absence("more lines".into(), 0)),
                Some(json!({"learning": false})),
                Some(json!({"waits_for": "x"})),
                Some(lists("empty")),
                Some("on".into()),
            ],
        );
        assert_eq!(
            of(other)[1..],
            [
                "devices off",
                "absence waits",
                "uploads waits",
                "rhythms on",
                "habits waits",
                "lists on",
                "profiles on"
            ]
        );
    }
}
