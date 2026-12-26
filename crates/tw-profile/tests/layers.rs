//! Kind, maker, model, the owner's own file, and devices of several kinds.

mod common;
use common::*;
use tw_profile::{Origin, Profiles, Settings, Text};

fn cam() -> Text {
    file(
        "cam",
        &[
            rule("cam-no-login", "never", &began("inside", "22, 3389"), &[]),
            rule("cam-may-store", "may", &began("inside", "445"), &[]),
        ],
    )
}

fn wrong(files: Vec<Text>, owner: Option<&str>) -> String {
    match load(files, owner) {
        Ok(_) => panic!("was loaded"),
        Err(p) => p.to_string(),
    }
}

#[test]
fn a_lower_layer_adds_and_narrows() {
    let maker = file(
        "cam/acme",
        &[rule(
            "cam-acme-no-share",
            "never",
            &began("inside", "445"),
            &[],
        )],
    );
    let model = file(
        "cam/acme/one",
        &[rule(
            "cam-acme-one-no-web",
            "never",
            &began("outside", "80"),
            &[],
        )],
    );
    let p = load(vec![cam(), maker, model], None).unwrap();
    let plan = |d| p.plan(&device("", &[d]));
    let share = |d| broken(&plan(d), INSIDE, 445);
    // The kind allows it, and the maker forbids it for its own.
    assert!(share("cam").is_empty());
    assert_eq!(share("cam/acme"), ["cam-acme-no-share"]);
    assert_eq!(share("cam/acme/one"), ["cam-acme-no-share"]);
    assert!(share("cam/other").is_empty());
    assert!(broken(&plan("cam/acme"), OUTSIDE, 80).is_empty());
    assert_eq!(
        broken(&plan("cam/acme/one"), OUTSIDE, 80),
        ["cam-acme-one-no-web"]
    );
    // Everything of the kind still holds.
    for d in ["cam", "cam/acme", "cam/acme/one", "cam/other/x"] {
        assert_eq!(broken(&plan(d), INSIDE, 22), ["cam-no-login"], "{d}");
    }
}

#[test]
fn no_shipped_layer_loosens() {
    let more = |what: &str, when: &str| {
        let start = what.replace('/', "-");
        file(what, &[rule(&format!("{start}-may"), "may", when, &[])])
    };
    for what in ["cam/acme", "cam/acme/one"] {
        for when in [
            began("inside", "22"),
            began("anywhere", "\"3000-4000\""),
            "side = \"began\", with = \"inside\", proto = \"tcp\"".to_string(),
        ] {
            let e = wrong(vec![cam(), more(what, &when)], None);
            assert!(
                e.contains("allows some of what cam-no-login forbids"),
                "{when}: {e}"
            );
        }
        for when in [
            began("outside", "22"),
            began("inside", "\"23-3388\""),
            asked("inside", "22"),
        ] {
            assert!(load(vec![cam(), more(what, &when)], None).is_ok(), "{when}");
        }
    }
    // A model below its maker, and within one file.
    let maker = file(
        "cam/acme",
        &[rule(
            "cam-acme-no-web",
            "never",
            &began("outside", "80"),
            &[],
        )],
    );
    let e = wrong(
        vec![cam(), maker, more("cam/acme/one", &began("outside", "80"))],
        None,
    );
    assert!(e.contains("cam-acme-no-web forbids"), "{e}");
    let both = file(
        "cam",
        &[
            rule("cam-no", "never", &began("inside", "22"), &[]),
            rule("cam-may", "may", &began("inside", "22"), &[]),
        ],
    );
    assert!(wrong(vec![both], None).contains("cam-no forbids"));
    // The same for findings and amounts.
    let f = |name: &str, says| {
        rule(
            name,
            says,
            "with = \"inside\", finding = \"host_sweep\"",
            &[],
        )
    };
    let e = wrong(
        vec![
            file("cam", &[f("cam-no-sweep", "never")]),
            file("cam/acme", &[f("cam-acme-may", "may")]),
        ],
        None,
    );
    assert!(e.contains("cam-no-sweep forbids"), "{e}");
}

#[test]
fn the_owner_wins_over_all() {
    let maker = file(
        "cam/acme",
        &[rule(
            "cam-acme-no-share",
            "never",
            &began("inside", "445"),
            &[],
        )],
    );
    let files = || vec![cam(), maker.clone()];
    let own = |name: &str, says: &str, when: &str, whom: &str| {
        let from = "source = { from = \"owner\" }";
        rule(name, says, when, &[from, &format!("for = {{ {whom} }}")])
    };
    // He allows one machine to one device, by its address.
    let to = format!(
        "{}, addresses = [\"{INSIDE}\"]",
        began("anywhere", "22, 445")
    );
    let text = owner(&own("own-porch", "may", &to, "device = \"Porch\""));
    let p = load(files(), Some(&text)).unwrap();
    let porch = p.plan(&device("porch", &["cam/acme"]));
    assert!(broken(&porch, INSIDE, 22).is_empty() && broken(&porch, INSIDE, 445).is_empty());
    assert_eq!(broken(&porch, "192.0.2.21", 22), ["cam-no-login"]);
    assert_eq!(
        broken(&p.plan(&device("yard", &["cam"])), INSIDE, 22),
        ["cam-no-login"]
    );

    // He forbids what the kind allows.
    let text = owner(&own(
        "own-no-share",
        "never",
        &began("inside", "445"),
        "kind = \"CAM\"",
    ));
    let p = load(files(), Some(&text)).unwrap();
    assert_eq!(
        broken(&p.plan(&device("", &["cam"])), INSIDE, 445),
        ["own-no-share"]
    );

    // He turns a rule off, everywhere or for some.
    let off = |rule: &str, more: &str| {
        owner(&format!(
            "[[off]]\nrule = {rule:?}\nreason = \"mine does\"\n{more}"
        ))
    };
    let p = load(files(), Some(&off("Cam-No-Login", ""))).unwrap();
    assert!(broken(&p.plan(&device("", &["cam"])), INSIDE, 22).is_empty());
    let p = load(
        files(),
        Some(&off("cam-no-login", "for = { maker = \"Acme\" }")),
    )
    .unwrap();
    assert!(broken(&p.plan(&device("", &["cam/ACME"])), INSIDE, 22).is_empty());
    assert_eq!(
        broken(&p.plan(&device("", &["cam"])), INSIDE, 22),
        ["cam-no-login"]
    );
    assert_eq!(p.status().owner_off, 1);
}

#[test]
fn the_owner_has_to_say_why_and_for_whom() {
    for (body, why) in [
        (
            "[[off]]\nrule = \"cam-no-login\"\n".to_string(),
            "missing field `reason`",
        ),
        (
            "[[off]]\nrule = \"cam-no-login\"\nreason = \" \"\n".into(),
            "reason is missing",
        ),
        (
            rule("own-x", "may", &began("inside", "22"), &[]),
            "needs `for`",
        ),
        (
            rule("own-x", "may", &began("inside", "22"), &["for = {}"]),
            "needs `for`",
        ),
        (
            rule(
                "own-x",
                "may",
                &began("inside", "22"),
                &["for = { device = \" \" }"],
            ),
            "needs `for`",
        ),
        (
            rule(
                "cam-x",
                "may",
                &began("inside", "22"),
                &["for = { kind = \"cam\" }"],
            ),
            "begins with own-",
        ),
        (
            rule(
                "own-x",
                "may",
                &began("inside", "22"),
                &["for = { kind = \"cam\" }"],
            )
            .repeat(2),
            "two of this name",
        ),
        (
            rule(
                "own-x",
                "may",
                &began("inside", "22"),
                &["for = { kind = \"cam\" }", "samples = []"],
            ),
            "samples are for shipped",
        ),
    ] {
        let e = wrong(vec![cam()], Some(&owner(&body)));
        assert!(e.contains(why), "{e}\n{body}");
    }
    let e = wrong(vec![cam()], Some(&cam().text));
    assert!(e.contains("your own file"), "{e}");
}

/// An update renames one rule and drops another, both of which the owner turned off.
#[test]
fn an_update_never_passes_over_the_owners_file_in_silence() {
    let own = owner(
        "[[off]]\nrule = \"cam-old\"\nreason = \"a\"\n[[off]]\nrule = \"cam-gone\"\nreason = \"b\"\n",
    );
    let new = |retired: &str| {
        let t = all(vec![cam()], retired);
        Profiles::load(&t, Some(&own), &Settings::default())
    };
    let retired = "[[retired]]\nname = \"cam-old\"\ndate = \"2026-12-31\"\nnow = \"cam-no-login\"\nreason = \"says more\"\n[[retired]]\nname = \"cam-gone\"\ndate = \"2026-12-31\"\nreason = \"was wrong\"\n";
    let p = new(retired).unwrap();
    assert_eq!((p.warnings.len(), p.status().warnings), (2, 2));
    assert!(
        p.warnings[0].contains("cam-old is called cam-no-login"),
        "{:?}",
        p.warnings
    );
    assert!(
        p.warnings[1].contains("cam-gone is gone"),
        "{:?}",
        p.warnings
    );
    // What he wanted still holds under the new name.
    assert!(broken(&p.plan(&device("", &["cam"])), INSIDE, 22).is_empty());
    // And a name that nobody knows is an error.
    let e = new("").err().unwrap().to_string();
    assert!(
        e.contains("never was a rule cam-old") && e.contains("never was a rule cam-gone"),
        "{e}"
    );
    // A kind that is not there, and a rule of another kind.
    let body = "[[off]]\nrule = \"cam-no-login\"\nreason = \"a\"\nfor = { kind = \"boat\" }\n";
    let p = load(vec![cam()], Some(&owner(body))).unwrap();
    assert!(
        p.warnings[0].contains("no shipped profile has the kind boat"),
        "{:?}",
        p.warnings
    );
    let nas = file(
        "nas",
        &[rule("nas-no", "never", &began("inside", "22"), &[])],
    );
    let p = load(vec![cam(), nas], Some(&owner(&body.replace("boat", "nas")))).unwrap();
    assert!(
        p.warnings[0].contains("no rule of the kind"),
        "{:?}",
        p.warnings
    );
}

/// What one kind of a device allows, no other kind of it forbids.
#[test]
fn a_device_of_several_kinds() {
    let nas = file(
        "nas",
        &[
            rule("nas-no-web", "never", &began("outside", "80"), &[]),
            rule("nas-may-copy", "may", &began("inside", "22"), &[]),
        ],
    );
    let strict = file(
        "nas/acme",
        &[rule(
            "nas-acme-no-copy",
            "never",
            &began("inside", "22"),
            &[],
        )],
    );
    let p = load(vec![cam(), nas, strict], None).unwrap();
    let get = |roles: &[&str], to, port| broken(&p.plan(&device("", roles)), to, port);
    for roles in [["cam", "nas"], ["nas", "cam"]] {
        assert!(get(&roles, INSIDE, 22).is_empty());
        // What none of them allows is still forbidden by one of them.
        assert_eq!(get(&roles, INSIDE, 3389), ["cam-no-login"]);
        assert_eq!(get(&roles, OUTSIDE, 80), ["nas-no-web"]);
    }
    assert_eq!(get(&["cam"], INSIDE, 22), ["cam-no-login"]);
    // The maker has taken back what the kind allows, so the other kind forbids it, too.
    assert_eq!(
        get(&["cam", "nas/acme"], INSIDE, 22),
        ["cam-no-login", "nas-acme-no-copy"]
    );
    // One label twice is one.
    assert_eq!(get(&["cam", "Cam", "cam"], INSIDE, 22), ["cam-no-login"]);
    assert_eq!(get(&["cam", "cam/x"], INSIDE, 22), ["cam-no-login"]);
}

#[test]
fn labels_as_people_write_them() {
    let mut f = file(
        "cam-two",
        &[rule("cam-two-no", "never", &began("inside", "22"), &[])],
    );
    f.text = f.text.replace("title", "also = [\"eye\"]\ntitle");
    let p = load(vec![f], None).unwrap();
    for l in ["cam-two", "Cam Two", " CAM_two ", "Eye"] {
        let plan = p.plan(&device("", &[l]));
        assert_eq!(broken(&plan, INSIDE, 22), ["cam-two-no"], "{l}");
        assert!(plan.unknown_kinds.is_empty());
    }
    let plan = p.plan(&device("", &["Boat"]));
    assert_eq!(plan.unknown_kinds, ["boat"]);
    assert_eq!(plan.rules().count(), 0);
}

#[test]
fn one_setting_leaves_out_a_source() {
    let link =
        "source = { from = \"maker\", link = \"https://a.example/x\", date = \"2026-12-25\" }";
    let f = file(
        "cam",
        &[
            rule("cam-no-a", "never", &began("inside", "22"), &[link]),
            rule("cam-no-b", "never", &began("inside", "23"), &[]),
        ],
    );
    let own = owner(&rule(
        "own-c",
        "never",
        &began("inside", "24"),
        &[
            "source = { from = \"seen-here\" }",
            "for = { kind = \"cam\" }",
        ],
    ));
    let get = |out: &[Origin]| {
        let set = Settings {
            leave_out: out.to_vec(),
            ..Settings::default()
        };
        let p = Profiles::load(&all(vec![f.clone()], ""), Some(&own), &set).unwrap();
        let plan = p.plan(&device("", &["cam"]));
        let names: Vec<String> = plan.rules().map(|r| r.name.clone()).collect();
        (names.join(" "), p.status().left_out)
    };
    assert_eq!(get(&[]), ("cam-no-a cam-no-b own-c".into(), 0));
    assert_eq!(get(&[Origin::Maker]), ("cam-no-b own-c".into(), 1));
    assert_eq!(get(&[Origin::Job]), ("cam-no-a own-c".into(), 1));
    assert_eq!(
        get(&[Origin::SeenHere, Origin::Maker]),
        ("cam-no-b".into(), 2)
    );
}

/// Amounts can be written, with somebody who says so.
#[test]
fn an_amount_for_one_connection() {
    let link =
        "source = { from = \"maker\", link = \"https://a.example/x\", date = \"2026-12-25\" }";
    let when = began("outside", "443");
    let f = |n: u64| {
        let more = format!("sent_at_most = {n}");
        file(
            "cam",
            &[rule("cam-little", "should", &when, &[link, &more])],
        )
    };
    let get = |n| {
        broken(
            &load(vec![f(n)], None).unwrap().plan(&device("", &["cam"])),
            OUTSIDE,
            443,
        )
    };
    assert!(get(5_000).is_empty());
    assert_eq!(get(4_999), ["cam-little"]);
}

#[test]
fn rules_for_a_device_that_has_another_name_now() {
    let own = "schema = 1\nlayer = \"owner\"\n\
        [[off]]\nrule = \"cam-no-login\"\nreason = \"an old one\"\nfor = { device = \"Front Door\" }\n\
        [[off]]\nrule = \"cam-no-login\"\nreason = \"all\"\nfor = { kind = \"cam\" }\n";
    let p = load(vec![cam()], Some(own)).unwrap();
    assert!(p.for_nobody(["front door", "hall"]).is_empty());
    assert_eq!(p.for_nobody(["hall"]), ["cam-no-login"]);
    assert_eq!(p.for_nobody([]), ["cam-no-login"]);
    assert!(load(vec![cam()], None).unwrap().for_nobody([]).is_empty());
}
