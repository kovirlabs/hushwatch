//! What the checker refuses, one thing at a time, and files made to do harm.

mod common;
use common::*;
use std::time::{Duration, Instant};
use tw_profile::{Problems, Profiles, Settings, Text, check, folder};

const HIT: &str = "{ gives = \"full\", with = \"inside\", port = 22 }";
const NEAR: &str = "{ gives = \"nothing\", with = \"inside\", port = 80 }";

/// One good rule, with something else in it.
fn with(more: &[&str]) -> Text {
    let samples = format!("samples = [{HIT}, {NEAR}]");
    let mut all = vec![samples.as_str()];
    all.extend(more);
    file(
        "cam",
        &[rule("cam-no-login", "never", &began("inside", "22"), &all)],
    )
}

fn verdict(files: Vec<Text>) -> Result<usize, Problems> {
    check(&load(files, None)?)
}

fn refused(f: Text, why: &str) {
    let e = verdict(vec![f.clone()]).expect_err(&f.text).to_string();
    assert!(e.contains(why), "expected {why:?}: {e}");
}

#[test]
fn a_good_one_passes() {
    assert_eq!(verdict(vec![with(&[])]), Ok(2));
}

#[test]
fn what_is_missing_or_unknown() {
    refused(with(&["colour = 1"]), "unknown field `colour`");
    refused(with(&["reason"]), "missing field `reason`");
    refused(with(&["reason = \"  \""]), "the reason is missing");
    refused(with(&["reason = \"a\\u202eb\""]), "plain text");
    refused(with(&["source"]), "missing field `source`");
    refused(with(&["status"]), "missing field `status`");
    refused(
        with(&["source = { from = \"job\", by = \"me\" }"]),
        "unknown field `by`",
    );
    refused(
        with(&["when = { side = \"began\", with = \"inside\", proto = \"tcp\", port = 22 }"]),
        "unknown field `port`",
    );
    refused(
        with(&["when = { with = \"inside\" }"]),
        "needs side and proto",
    );
    refused(with(&["says = \"block\""]), "unknown variant `block`");
    let mut f = with(&[]);
    f.text = f.text.replace("schema = 1", "schema = 2");
    refused(f, "schema 2 is not known");
    let mut f = with(&[]);
    f.text = f.text.replace("schema = 1\n", "");
    refused(f, "needs schema = 1");
    refused(
        with(&["for = { kind = \"cam\" }"]),
        "only for the owner's file",
    );
}

#[test]
fn sources() {
    let from = |s: &str| format!("source = {{ {s} }}");
    let both = "link = \"https://a.example/x\", date = \"2026-12-25\"";
    assert!(verdict(vec![with(&[&from(&format!("from = \"maker\", {both}"))])]).is_ok());
    for (s, why) in [
        (
            "from = \"seen-elsewhere\"".to_string(),
            "seen elsewhere are not taken",
        ),
        (
            "from = \"owner\"".into(),
            "a shipped rule comes from the job or from the maker",
        ),
        ("from = \"seen-here\"".into(), "a shipped rule comes from"),
        ("from = \"rumour\"".into(), "is not known"),
        ("from = \"maker\"".into(), "needs the link and the date"),
        (
            "from = \"maker\", link = \"https://a.example/x\"".into(),
            "needs the link and the date",
        ),
        (format!("from = \"job\", {both}"), "has no link"),
        (
            format!("from = \"maker\", {}", both.replace("https", "http")),
            "must begin with https",
        ),
        (
            format!("from = \"maker\", {}", both.replace("12-25", "25-12")),
            "the date must be",
        ),
    ] {
        refused(with(&[&from(&s)]), why);
    }
    // In the owner's file and with any setting, too.
    let own = owner(&rule(
        "own-x",
        "may",
        &began("inside", "22"),
        &[
            "source = { from = \"seen-elsewhere\" }",
            "for = { kind = \"cam\" }",
        ],
    ));
    let e = load(vec![with(&[])], Some(&own)).err().unwrap();
    assert!(e.to_string().contains("not taken"), "{e}");
}

#[test]
fn nothing_about_somebodys_network() {
    for bad in [
        "192.168.1.5",
        "10.1.2.3:80",
        "[::ffff:172.16.0.1]",
        "::ffff:c0a8:101",
        "fd12::1",
        "fe80::1%eth0",
        "169.254.0.1",
        "100.100.0.1",
    ] {
        refused(
            with(&[&format!("reason = \"talks to {bad} only\"")]),
            "a private or local address",
        );
    }
    for bad in [
        "02:00:5e:10:00:ff",
        "02-00-5E-10-00-FF",
        "0200.5e10.00ff",
        "02005e1000ff",
    ] {
        refused(
            with(&[&format!("reason = \"it is {bad}\"")]),
            "a hardware address",
        );
    }
    let when = |more: &str| format!("when = {{ {}, {more} }}", began("anywhere", "22"));
    for bad in [
        "8.0.0.0/5",
        "0.0.0.0/0",
        "::/0",
        "::ffff:0:0/96",
        "192.168.0.0/16",
    ] {
        refused(
            with(&[&when(&format!("addresses = [\"{bad}\"]"))]),
            "a private or local address",
        );
    }
    refused(
        with(&[&when("addresses = [\"203.0.113.300\"]")]),
        "cannot be read",
    );
    // Also where nobody would look: in the name of a field, in a comment, or written
    // with escapes.
    refused(with(&["\"192.168.1.1\" = 1"]), "a private or local address");
    refused(
        with(&["reason = \"192.168.1.\\u0031\""]),
        "a private or local address",
    );
    let mut f = with(&[]);
    f.text += "# mine is 192.168.1.7\n";
    refused(f.clone(), "a private or local address");
    f.text = f.text.replace("192.168.1.7", "02:00:5e:10:00:ff");
    refused(f, "a hardware address");
}

#[test]
fn names_that_hold_a_number_of_one_device() {
    let when = |n: &str| format!("when = {{ {}, names = [{n:?}] }}", began("outside", "443"));
    let name = |n: &str| {
        let samples = "samples = [{ gives = \"full\", with = \"outside\", port = 443, name = \"x.cloud.example\" }, { gives = \"nothing\", with = \"outside\", port = 443, name = \"cloud.example.net\" }]";
        with(&[&when(n), samples])
    };
    assert_eq!(
        verdict(vec![name("*.Cloud.Example.")]),
        Ok(2),
        "in any case"
    );
    for bad in [
        "cam-00123456.cloud.example",
        "a1b2c3d4.cloud.example",
        "sn12x34y56z.cloud.example",
    ] {
        refused(name(bad), "the number of one device");
    }
    for bad in [
        "*",
        "*.example",
        "a.*.example",
        "example",
        "a b.example",
        "192.0.2.1",
        "ä.example",
    ] {
        refused(name(bad), "is no name such as");
    }
}

#[test]
fn names_of_rules() {
    let named = |n: &str| file("cam", &[rule(n, "never", &began("inside", "22"), &[])]);
    refused(named("Cam-No-Login"), "small letters");
    refused(named("cam-no-login "), "small letters");
    refused(named("no-login"), "must begin with cam-");
    refused(
        file(
            "own",
            &[rule("own-x", "never", &began("inside", "22"), &[])],
        ),
        "is not written as a name",
    );
    let one = || rule("cam-a", "never", &began("inside", "22"), &[]);
    refused(file("cam", &[one(), one()]), "two of this name");
    let e = verdict(vec![file("cam", &[one()]), file("cam/a", &[one()])]).unwrap_err();
    assert!(e.to_string().contains("must begin with cam-a-"), "{e}");
    // The same kind twice, also under another name.
    let mut other = file(
        "eye",
        &[rule("eye-a", "never", &began("inside", "22"), &[])],
    );
    other.text = other.text.replace("title", "also = [\"cam\"]\ntitle");
    let e = verdict(vec![with(&[]), other]).unwrap_err();
    assert!(e.to_string().contains("the kind cam is there twice"), "{e}");
    let e = verdict(vec![
        with(&[]),
        Text {
            name: "kind/b.toml".into(),
            ..with(&[])
        },
    ])
    .unwrap_err();
    assert!(
        e.to_string().contains("another file is about the same"),
        "{e}"
    );
    let e = verdict(vec![file(
        "cam/acme",
        &[rule("cam-acme-a", "never", &began("inside", "22"), &[])],
    )])
    .unwrap_err();
    assert!(e.to_string().contains("there is no kind cam"), "{e}");
}

#[test]
fn a_name_is_never_used_twice() {
    let files = || vec![with(&[])];
    let get = |t: Vec<Text>| {
        Profiles::load(&t, None, &Settings::default())
            .err()
            .unwrap()
            .to_string()
    };
    let gone = |n: &str, more: &str| {
        format!("[[retired]]\nname = {n:?}\ndate = \"2026-12-31\"\nreason = \"x\"\n{more}")
    };
    let mut t = all(files(), &gone("cam-no-login", ""));
    assert!(get(t.clone()).contains("stands there twice"));
    t[1].text = t[1].text.replace("used = [\"cam-no-login\"]", "used = []");
    let e = get(t.clone());
    assert!(
        e.contains("was used before, and is never used again"),
        "{e}"
    );
    t[1].text = "schema = 1\nused = []".into();
    assert!(get(t.clone()).contains("cam-no-login is missing under `used`"));
    t[1].text = "schema = 1\nused = [\"cam-no-login\", \"cam-lost\"]".into();
    assert!(get(t).contains("no rule has the name cam-lost any more"));
    let t = all(files(), &gone("cam-old", "now = \"cam-nowhere\""));
    assert!(get(t).contains("there is no rule cam-nowhere"));
    assert!(get(files()).contains("names.toml is missing"));
}

#[test]
fn amounts_and_ports() {
    refused(
        with(&["says = \"should\"", "sent_at_most = 5"]),
        "cannot follow from the job",
    );
    refused(with(&["says = \"should\""]), "needs sent_at_most");
    refused(with(&["sent_at_most = 5"]), "goes with `should`");
    for bad in [
        "0", "70000", "-1", "\"9-8\"", "\"1-\"", "\"0-5\"", "\"x\"", "1.5", "[22]",
    ] {
        refused(
            with(&[&format!("when = {{ {} }}", began("inside", bad))]),
            "a port is 1 to 65535",
        );
    }
    refused(
        with(&["when = { with = \"inside\", finding = \"rumour\" }"]),
        "the finding must be one of",
    );
    refused(
        with(&["when = { with = \"inside\", finding = \"host_sweep\", side = \"began\" }"]),
        "goes with nothing",
    );
}

#[test]
fn samples_have_to_show_both() {
    let s = |s: &str| with(&[&format!("samples = [{s}]")]);
    refused(with(&["samples"]), "needs samples");
    refused(s(HIT), "needs samples");
    refused(s(NEAR), "needs samples");
    let miss = NEAR.replace("nothing", "full");
    refused(
        s(&format!("{HIT}, {NEAR}, {miss}")),
        "sample 3, by zeek: expected",
    );
    let hit = HIT.replace("full", "nothing");
    refused(s(&format!("{HIT}, {NEAR}, {hit}")), "sample 3");
    let far = "{ gives = \"nothing\", with = \"outside\", port = 80 }";
    refused(s(&format!("{HIT}, {far}")), "is not near");
    let anywhere = "{ gives = \"nothing\", with = \"anywhere\", port = 22 }";
    refused(
        s(&format!("{HIT}, {anywhere}")),
        "must be inside or outside",
    );
    let allowed = HIT.replace("full", "allowed");
    refused(s(&format!("{allowed}, {NEAR}")), "cannot give");
    // Two rules for one thing.
    let two = |n: &str| {
        rule(
            n,
            "never",
            &began("inside", "22"),
            &[&format!("samples = [{HIT}, {NEAR}]")],
        )
    };
    refused(
        file("cam", &[two("cam-a"), two("cam-b")]),
        "[\"cam-a\", \"cam-b\"]",
    );
}

fn quick(f: Text, why: &str) {
    let t = Instant::now();
    refused(f, why);
    assert!(t.elapsed() < Duration::from_secs(10), "{:?}", t.elapsed());
}

#[test]
fn files_made_to_do_harm() {
    let raw = |s: String| Text {
        name: "kind/cam.toml".into(),
        text: s,
    };
    let set = Settings::default();
    quick(raw("#".repeat(set.file_bytes + 1)), "is larger than");
    let n = set.file_bytes / 2 - 100;
    quick(
        raw(format!(
            "schema = 1\nx = {}{}",
            "[".repeat(n),
            "]".repeat(n)
        )),
        "kind/cam.toml",
    );
    quick(
        raw(format!("schema = 1\n{}x = 1", "a.".repeat(n))),
        "kind/cam.toml",
    );
    quick(
        raw(format!("schema = 1\n[{}x]", "a.".repeat(n))),
        "kind/cam.toml",
    );
    quick(
        raw(format!(
            "schema = 1\nx = {}{}",
            "[".repeat(12),
            "]".repeat(12)
        )),
        "goes deeper than 8",
    );
    quick(
        raw(format!(
            "schema = 1\nx = {}1{}",
            "{ a = ".repeat(12),
            " }".repeat(12)
        )),
        "goes deeper than 8",
    );
    quick(raw("[a]\n".repeat(20_000)), "line 2");
    quick(raw("\0\u{1}".into()), "kind/cam.toml");
    quick(
        raw(format!("schema = 1\nreason = \"{}\"", "02:".repeat(80_000))),
        "kind/cam.toml",
    );
    // Too many of everything.
    let many = |n: usize| {
        let rules: Vec<String> = (0..n)
            .map(|i| rule(&format!("cam-r{i}"), "never", &began("inside", "22"), &[]))
            .collect();
        file("cam", &rules)
    };
    assert!(load(vec![many(200)], None).is_ok());
    quick(many(201), "201 are more than 200");
    // The rules of such a file are not even looked at.
    let mut f = many(201);
    f.text = f.text.replace("because of its job", " ");
    assert_eq!(verdict(vec![f]).unwrap_err().0.len(), 1);
    let ports = (1..=101)
        .map(|p| p.to_string())
        .collect::<Vec<_>>()
        .join(", ");
    quick(
        with(&[&format!("when = {{ {} }}", began("inside", &ports))]),
        "more than 100 entries",
    );
    let own = owner(&"[[off]]\nrule = \"cam-r1\"\nreason = \"x\"\n".repeat(201));
    let e = load(vec![many(2)], Some(&own)).err().unwrap();
    assert!(e.to_string().contains("201 are more than 200"), "{e}");
    let small = Settings {
        rules: 150,
        files: 3,
        ..set
    };
    let get = |t: &[Text]| Profiles::load(t, None, &small).err().unwrap().to_string();
    assert!(get(&[many(151)]).contains("more than 150 rules"));
    assert!(get(&vec![with(&[]); 4]).contains("more than 3 files"));
    // A text with an order for the terminal does not reach it, and problems are cut.
    let e = verdict(vec![with(&["reason = \"\"", "name = \"\\u001b[2J\\nok\""])]).unwrap_err();
    assert!(
        e.0.iter().all(|l| !l.chars().any(char::is_control)),
        "{e:?}"
    );
    let bad: Vec<String> = (0..150)
        .map(|i| rule(&format!("Bad{i}"), "never", &began("inside", "22"), &[]))
        .collect();
    let e = verdict(vec![file("cam", &bad)]).unwrap_err();
    assert_eq!(e.0.len(), 101);
    assert!(e.0[100].starts_with("and "), "{}", e.0[100]);
}

#[test]
fn the_folder() {
    let set = Settings::default();
    let d = tempfile::tempdir().unwrap();
    let put = |n: &str, s: &[u8]| std::fs::write(d.path().join(n), s).unwrap();
    let get = || folder(d.path(), &set).map_err(|p| p.to_string());
    std::fs::create_dir(d.path().join("kind")).unwrap();
    for t in all(vec![with(&[])], "") {
        put(&t.name, t.text.as_bytes());
    }
    let t = get().unwrap();
    assert_eq!(t.len(), 2);
    assert!(Profiles::load(&t, None, &set).is_ok());
    for (name, text, why) in [
        ("kind/readme.md", &b"x"[..], "does not belong here"),
        ("cam.toml", b"x", "does not belong here"),
        ("kind/b.toml", b"\xff", "is not UTF-8"),
        (
            "kind/b.toml",
            &vec![b'#'; set.file_bytes + 1],
            "is larger than",
        ),
    ] {
        put(name, text);
        let e = get().unwrap_err();
        assert!(e.contains(why), "{e}");
        std::fs::remove_file(d.path().join(name)).unwrap();
    }
    let few = Settings {
        files: 1,
        ..Settings::default()
    };
    assert!(
        folder(d.path(), &few)
            .unwrap_err()
            .to_string()
            .contains("more than 1 files")
    );
    std::fs::create_dir_all(d.path().join("kind/deep.toml")).unwrap();
    assert!(get().unwrap_err().contains("does not belong here"));
}

/// Whatever somebody wrote, nothing that gives orders to a terminal is passed on.
#[test]
fn no_orders_to_the_terminal() {
    const ESC: &str = "\u{1b}[2J\u{202e}\n";
    let odd = |s: &str| s.chars().any(|c| c.is_control() || c == '\u{202e}');
    let set = Settings::default();
    let clean = |t: &[Text], own: Option<&str>| {
        let e = Profiles::load(t, own, &set).err().expect("refused");
        assert!(!e.0.iter().any(|l| odd(l)), "{e:?}");
        e.to_string()
    };
    let good = all(vec![with(&[])], "");
    // Names of files, also of good ones, from whoever calls it.
    for name in [
        &format!("kind/{ESC}.toml")[..],
        "kind/../x.toml",
        "kind/a b.toml",
        "kind/.toml",
        "kind/x",
        "kind/a/b.toml",
        "/etc/x.toml",
        "other.toml",
        "",
    ] {
        let mut t = good.clone();
        t[0].name = name.into();
        assert!(
            clean(&t, None).contains("is no name for a file"),
            "{name:?}"
        );
        t[0].text = "x".into();
        clean(&t, None);
    }
    // Every text of a file, one after the other, with an escape in it.
    let esc = "\\u001b[2J\\u202e\\n";
    let link =
        "source = { from = \"maker\", link = \"https://a.example/x\", date = \"2026-12-25\" }";
    let shipped = with(&[link])
        .text
        .replace("title = \"x\"", "title = \"x\"\nalso = [\"eye\"]");
    let names = "schema = 1\nused = [\"cam-no-login\"]\n[[retired]]\nname = \"cam-old\"\ndate = \"2026-12-31\"\nnow = \"cam-no-login\"\nreason = \"why\"\n";
    let own = owner(&format!(
        "{}[[off]]\nrule = \"cam-old\"\nreason = \"mine\"\nfor = {{ kind = \"boat\" }}\n",
        rule(
            "own-x",
            "may",
            &began("inside", "22"),
            &["for = { kind = \"cam\" }", link]
        )
    ));
    let spoil = |s: &str| -> Vec<String> {
        let ends: Vec<usize> = s
            .match_indices('"')
            .map(|(i, _)| i)
            .skip(1)
            .step_by(2)
            .collect();
        ends.iter()
            .map(|i| format!("{}{esc}{}", &s[..*i], &s[*i..]))
            .collect()
    };
    let text = |name: &str, text: &str| Text {
        name: name.into(),
        text: text.into(),
    };
    let base = [text("kind/cam.toml", &shipped), text("names.toml", names)];
    let p = Profiles::load(&base, Some(&own), &set).unwrap();
    assert_eq!(p.warnings.len(), 2);
    let mut n = 0;
    for (i, all) in [spoil(&shipped), spoil(names), spoil(&own)]
        .into_iter()
        .enumerate()
    {
        for s in all {
            let mut t = base.clone();
            let mut o = own.clone();
            if i < 2 {
                t[i].text = s.clone()
            } else {
                o = s.clone()
            }
            n += 1;
            match Profiles::load(&t, Some(&o), &set).and_then(|p| check(&p).map(|_| p)) {
                Err(e) => assert!(!e.0.iter().any(|l| odd(l)), "{s}\n{e:?}"),
                // What a label is compared with may hold anything, but is not shown so.
                Ok(p) => {
                    assert!(!p.warnings.iter().any(|w| odd(w)), "{:?}", p.warnings);
                    for (_, r) in p.rules() {
                        assert!(!odd(&format!("{}{}", r.name, r.reason)), "{s}");
                    }
                    let plan = p.plan(&device("", &["cam"]));
                    for r in plan.rules() {
                        assert!(
                            !odd(&format!("{}{}{:?}", r.name, r.reason, r.source.link)),
                            "{s}"
                        );
                    }
                }
            }
        }
    }
    assert!(n > 35, "{n}");
    // A kind that no profile knows is shown to the owner.
    let plan = p.plan(&device("", &[&format!("boat{ESC}x")]));
    assert!(
        !plan.unknown_kinds.iter().any(|k| odd(k)),
        "{:?}",
        plan.unknown_kinds
    );
    // And a file in the folder.
    let d = tempfile::tempdir().unwrap();
    std::fs::create_dir(d.path().join("kind")).unwrap();
    std::fs::write(d.path().join("kind").join("\u{1b}[2J.toml"), "x").unwrap();
    let e = folder(d.path(), &set).unwrap_err();
    assert!(!e.0.iter().any(|l| odd(l)), "{e:?}");
}

#[test]
fn an_owners_file_that_cannot_be_read() {
    let d = tempfile::tempdir().unwrap();
    let set = Settings::default();
    let of = |p: &std::path::Path| tw_profile::owner_file(p, &set);
    let p = d.path().join("own.toml");
    assert!(of(&p).is_err() && of(d.path()).unwrap_err().to_string().contains("is no file"));
    std::fs::write(&p, "x".repeat(set.file_bytes)).unwrap();
    assert_eq!(of(&p).unwrap().len(), set.file_bytes);
    std::fs::write(&p, "x".repeat(set.file_bytes + 1)).unwrap();
    assert!(of(&p).unwrap_err().to_string().contains("larger than"));
    std::fs::write(&p, [0xff, 0xfe]).unwrap();
    assert!(of(&p).unwrap_err().to_string().contains("UTF-8"));
}
