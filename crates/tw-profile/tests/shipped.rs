//! The profiles that come with this version.

mod common;
use common::*;
use std::collections::BTreeSet;
use std::path::Path;
use tw_profile::{Notice, Origin, Place, Profiles, SHIPPED, Says, Settings, Side, check, folder};

fn shipped() -> Profiles {
    Profiles::shipped(None, &Settings::default()).unwrap()
}

const KINDS: [&str; 12] = [
    "camera",
    "hypervisor",
    "management-port",
    "nas",
    "plug",
    "printer",
    "recorder",
    "speaker",
    "switch",
    "thermostat",
    "tv",
    "ups",
];

/// Every rule has samples that it alone is hit by, and some near them that it is not.
/// `check` fails otherwise; what it refuses is shown in `refused.rs`.
#[test]
fn all_samples_do_what_they_say() {
    let p = shipped();
    let n = check(&p).unwrap_or_else(|e| panic!("{e}"));
    let s = p.status();
    println!("{} rules, {n} samples: {s:?}", s.rules);
    assert_eq!((s.kinds, s.files, s.left_out, s.should), (12, 12, 0, 0));
    assert!(n >= 2 * s.rules);
    let kinds: BTreeSet<&str> = p.rules().map(|(k, _)| k).collect();
    assert_eq!(kinds, BTreeSet::from(KINDS));
}

#[test]
fn the_program_holds_what_is_in_the_folder() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("profiles");
    let files = folder(&dir, &Settings::default()).unwrap();
    let there: Vec<(&str, String)> = files
        .iter()
        .map(|t| (&*t.name, t.text.replace("\r\n", "\n")))
        .collect();
    let built: Vec<(&str, String)> = SHIPPED
        .iter()
        .map(|(n, t)| (*n, t.replace("\r\n", "\n")))
        .collect();
    assert_eq!(there, built);
}

#[test]
fn every_rule_says_where_it_is_from() {
    for (kind, r) in shipped().rules() {
        assert!(r.name.starts_with(kind) && !r.reason.is_empty());
        match r.source.from {
            Origin::Job => assert!(r.source.link.is_none()),
            Origin::Maker => assert!(r.source.link.is_some() && r.source.date.is_some()),
            o => panic!("{}: {o:?}", r.name),
        }
        // What a maker says of one of his devices holds for that, and forbids nothing.
        assert!(
            r.says == Says::May || r.source.from == Origin::Job,
            "{}",
            r.name
        );
    }
}

/// What each kind may do by its job, and what stays forbidden beside it.
#[test]
fn exceptions_of_the_job() {
    let p = shipped();
    let one = |k: &str, to, port| broken(&p.plan(&device("", &[k])), to, port);
    for (k, ports) in [
        ("camera", &[22, 25, 80, 139, 445, 554][..]),
        ("tv", &[22, 139, 445, 2049, 3389, 8009]),
        ("speaker", &[80, 139, 445, 1400]),
        ("printer", &[22, 25, 139, 445]),
        ("switch", &[22, 23, 25, 1812]),
        ("nas", &[22, 23, 25, 139, 445, 873, 2049, 3389]),
        (
            "hypervisor",
            &[22, 23, 25, 445, 2049, 3260, 3389, 5900, 5985, 8006],
        ),
        ("management-port", &[22, 25, 445, 2049]),
        ("recorder", &[22, 25, 80, 445, 554, 2049, 3389, 8000]),
        ("ups", &[22, 25, 80, 443]),
        ("plug", &[80, 443, 1883, 8883]),
        ("thermostat", &[80, 443, 1883]),
    ] {
        for port in ports {
            assert!(one(k, INSIDE, *port).is_empty(), "{k} {port}");
        }
        assert!(one(k, OUTSIDE, 443).is_empty(), "{k}");
        assert_eq!(one(k, OUTSIDE, 23).len(), 1, "{k}");
    }
}

#[test]
fn a_box_with_two_jobs() {
    let p = shipped();
    let get = |roles: &[&str], to, port| broken(&p.plan(&device("", roles)), to, port);
    assert_eq!(get(&["tv"], OUTSIDE, 25), ["tv-no-mail"]);
    assert!(get(&["tv", "nas"], OUTSIDE, 25).is_empty());
    assert_eq!(get(&["tv", "nas"], INSIDE, 23), ["tv-no-telnet"]);
    // A camera that is its own recorder.
    let both = p.plan(&device("", &["camera", "recorder"]));
    let e = zeek(OUTSIDE, DEVICE, "tcp", 443, WHOLE);
    assert!(says(&both, &e, Side::Asked).is_empty());
    let e = zeek(OUTSIDE, DEVICE, "tcp", 23, WHOLE);
    assert_eq!(says(&both, &e, Side::Asked).len(), 2);
    let mut n = Default::default();
    assert!(
        both.look_at_finding("host_sweep", Place::Inside, true, &mut n)
            .is_empty()
    );
    let camera = p.plan(&device("", &["camera"]));
    assert_eq!(
        camera
            .look_at_finding("host_sweep", Place::Inside, true, &mut n)
            .len(),
        1
    );
}

/// There is nothing in a notice but words about the rule, and how much is behind it.
/// A new field has to be looked at here.
#[test]
fn a_notice_is_only_a_notice() {
    let p = shipped();
    let plan = p.plan(&device("", &["camera"]));
    let mut n = Default::default();
    let all = plan.look_at_finding("host_sweep", Place::Inside, true, &mut n);
    let Notice {
        rule: _,
        kind: _,
        reason: _,
        source: _,
        link: _,
        strength,
    } = all[0];
    let words = serde_json::to_value(all[0]).unwrap();
    assert!(
        words
            .as_object()
            .unwrap()
            .values()
            .all(|v| v.is_string() || v.is_null()),
        "{words}"
    );
    assert_eq!(serde_json::json!(strength), "weaker");
}

#[test]
fn the_status_is_numbers() {
    let p = shipped();
    for v in [
        serde_json::json!(p.status()),
        serde_json::json!(tw_profile::Counts::default()),
    ] {
        assert!(v.as_object().unwrap().values().all(|v| v.is_u64()), "{v}");
    }
}

/// The two files in the README are good ones.
#[test]
fn the_readme_is_right() {
    let all: Vec<&str> = include_str!("../README.md")
        .split("```toml\n")
        .skip(1)
        .map(|t| t.split("```").next().unwrap())
        .collect();
    let [kind, own] = all[..] else {
        panic!("{} files", all.len())
    };
    let kind = tw_profile::Text {
        name: "kind/camera.toml".into(),
        text: kind.into(),
    };
    assert_eq!(check(&load(vec![kind], None).unwrap()).unwrap(), 2);
    let p = Profiles::shipped(Some(own), &Settings::default()).unwrap();
    assert!(p.warnings.is_empty(), "{:?}", p.warnings);
    let get = |label, kind, to, port| broken(&p.plan(&device(label, &[kind])), to, port);
    assert!(get("Washing Machine", "plug", INSIDE, 445).is_empty());
    assert_eq!(get("lamp", "plug", INSIDE, 445), ["plug-no-remote-login"]);
    assert!(get("", "camera", "192.0.2.4", 23).is_empty());
    assert_eq!(get("", "camera", INSIDE, 23), ["camera-no-telnet"]);
}

#[test]
fn the_kinds_to_choose_from() {
    let all = tw_profile::kinds();
    assert_eq!(all.len(), 12);
    assert!(all.windows(2).all(|k| k[0].title < k[1].title));
    let p = Profiles::shipped(None, &Settings::default()).unwrap();
    for k in all {
        // Each of them, and each other name, has rules.
        for n in [&k.name, &k.title].into_iter().chain(&k.also) {
            let found = tw_profile::kind(n);
            assert!(n == &k.title || found == Some(k), "{n}");
        }
        let plan = p.plan(&common::device("", &[&k.name]));
        assert!(plan.unknown_kinds.is_empty() && plan.rules().count() > 0);
    }
    let name = |n| tw_profile::kind(n).map(|k| k.name.as_str());
    assert_eq!(name(" iDRAC "), Some("management-port"));
    assert_eq!(name("Smart Speaker"), Some("speaker"));
    for no in ["", "boat", "camera2", "job", "kind/camera"] {
        assert_eq!(name(no), None, "{no}");
    }
}
