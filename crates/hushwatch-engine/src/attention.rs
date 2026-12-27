//! What the page "What needs attention" shows: who is above Quiet, why, and what is not
//! being looked at. As with the devices, hushwatch-index shows it, and the engine calls
//! there. Read only: nothing comes back but whether it was taken.
//!
//! Nothing here is a number about a host. It gets the signs that stand, each with its times,
//! and one fixed text for each kind of sign, see [`words`].

use crate::config::Config;
use crate::index::Client;
use crate::reflex::{Attention, REPORTED, Raised, name_of};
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
                "A wrong clock or a sensor that fell behind may be the cause. Check the clocks, and the sources at the end of this page.",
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

/// Whose an address is, as the record of devices says.
pub enum Whose {
    /// Of the device with this hardware address, or of something behind it.
    One(String, bool),
    /// More than one may be using it.
    Disputed,
    Unknown,
}

fn ms(micros: i64) -> i64 {
    micros.div_euclid(1000)
}

fn host(r: &Raised, whose: &Whose, used: &mut BTreeSet<Evidence>) -> Value {
    let signs = r.reasons.iter().map(|x| {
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
        v
    });
    let mut v = json!({"address": r.who, "inside": r.inside, "level": name_of(r.level),
        "since": r.since.map(ms), "signs": signs.collect::<Vec<_>>()});
    match whose {
        Whose::One(mac, behind) => v["device"] = json!({"mac": mac, "behind": behind}),
        Whose::Disputed => v["disputed"] = true.into(),
        Whose::Unknown => {}
    }
    v
}

/// What the page gets if reflex is switched on. `more` is what it shows beside the hosts.
pub fn view(
    a: &Attention,
    whose: impl Fn(IpAddr) -> Whose,
    more: Map<String, Value>,
    wall: i64,
) -> Value {
    within(a, whose, more, wall, MOST)
}

fn within(
    a: &Attention,
    whose: impl Fn(IpAddr) -> Whose,
    more: Map<String, Value>,
    wall: i64,
    most: usize,
) -> Value {
    let (mut hosts, mut used) = (vec![], BTreeSet::new());
    let [mut act, mut watch] = a.left_out;
    let mut bytes = 0;
    for r in &a.hosts {
        let v = host(r, &whose(r.who), &mut used);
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
    pub guests: bool,
    pub ignored: usize,
    pub reports: bool,
    pub slow: bool,
}

impl Set {
    pub fn new(c: &Config) -> Set {
        let any = |f: &[&str]| c.inputs.iter().any(|i| f.contains(&&*i.format));
        let there = [
            ("connections", any(&["zeek-conn", "flowlanes"])),
            ("signatures", any(&["suricata-eve", "wazuh-alerts"])),
            ("decoys", any(&["opencanary", "decoys"])),
            ("logs", any(&["wazuh-alerts"])),
        ];
        let without = there.iter().filter(|x| !x.1).map(|x| x.0);
        let d = &c.devices;
        Set {
            without: without.collect(),
            guests: !(d.guest_networks.is_empty() && d.guest_vlans.is_empty()),
            ignored: c.rules.ignore_sources.len(),
            reports: d.reports,
            slow: c.slow.enabled,
        }
    }
}

/// The state of a detector in a word, from the numbers it has for the status. `None` is one
/// that is switched off.
pub fn states(
    set: &Set,
    [devices, absence, rhythms, habits, lists]: [Option<Value>; 5],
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
        let v = view(&a, |_| Whose::Unknown, Map::new(), 0);
        assert_eq!(v["hosts"].as_array().unwrap().len(), 9);
        assert_eq!(v["left_out"], json!({"act": 1, "watch": 2}));
        let what = v["hosts"][0]["signs"][0]["what"].as_str().unwrap();
        assert!(what.len() <= TEXT + 3 && !what.contains(['\n', '\u{202e}']));
        let one = v["hosts"][1].to_string().len();
        let v = within(&a, |_| Whose::Unknown, Map::new(), 0, 3 * one);
        let shown = v["hosts"].as_array().unwrap();
        assert_eq!((shown.len(), &shown[0]["level"]), (3, &json!("act")));
        assert_eq!(v["left_out"], json!({"act": 1, "watch": 8}));
        let v = within(&a, |_| Whose::Unknown, Map::new(), 0, 0);
        assert_eq!(v["left_out"], json!({"act": 2, "watch": 10}));
    }

    #[test]
    fn a_host_comes_with_its_times_the_words_and_whose_it_may_be() {
        let mut x = raised(1, Level::Watch, "reported as host_sweep");
        x.reasons[0].sources = (0..12).map(|n| format!("s{n:02}")).collect();
        let a = all(vec![
            x,
            raised(2, Level::Watch, "y"),
            raised(3, Level::Watch, "z"),
        ]);
        let whose = |a: IpAddr| match a.to_string().as_str() {
            "192.0.2.1" => Whose::One("00:00:5e:00:53:01".into(), true),
            "192.0.2.2" => Whose::Disputed,
            _ => Whose::Unknown,
        };
        let more = json!({"reading": true}).as_object().cloned().unwrap();
        let v = view(&a, whose, more, 7_000);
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
        let own = json!({"mac": "00:00:5e:00:53:01", "behind": true});
        assert_eq!((&h[0]["device"], &h[0]["disputed"]), (&own, &Value::Null));
        assert_eq!(
            (&h[1]["device"], &h[1]["disputed"]),
            (&Value::Null, &json!(true))
        );
        assert_eq!(
            (&h[2]["device"], &h[2]["disputed"]),
            (&Value::Null, &Value::Null)
        );
        let words = v["signs"].as_object().unwrap();
        assert_eq!(words.keys().collect::<Vec<_>>(), ["decoy_touched"]);
        assert_eq!(v["reading"], true);
    }

    #[test]
    fn a_detector_that_is_off_or_learns_is_named() {
        let mut set = Set {
            without: vec!["decoys"],
            guests: false,
            ignored: 0,
            reports: true,
            slow: true,
        };
        let of = |all: Vec<Value>| -> Vec<String> {
            let one = |v: &Value| {
                let s = |k: &str| v[k].as_str().unwrap().to_string();
                s("name") + " " + &s("state")
            };
            all.iter().map(one).collect()
        };
        let none = states(&set, [const { None }; 5]);
        let off = [
            "devices", "absence", "uploads", "rhythms", "habits", "lists",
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
                "lists trouble"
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
                "lists on"
            ]
        );
    }
}
