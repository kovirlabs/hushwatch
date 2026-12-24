//! Messages that must share a template, and messages that must not.

mod common;

use std::collections::HashMap;
use tw_template::{Field, template};
use tw_testgen::message::{KINDS, Rng};

fn text(message: &str) -> String {
    template(message, &[]).text
}

fn with(message: &str, fields: &[(&str, &str)]) -> String {
    let f: Vec<Field<'_>> = fields.iter().map(|(n, v)| Field::new(n, v)).collect();
    template(message, &f).text
}

/// Gate: every kind has one template over many messages with other names,
/// addresses, numbers and times, and no two kinds share one.
#[test]
fn one_template_for_each_generated_kind() {
    let mut rng = Rng::new(20_261_224);
    let mut seen: HashMap<u64, &str> = HashMap::new();
    for kind in KINDS {
        let first = kind.make(&mut rng);
        let t = common::of(&first);
        for _ in 0..500 {
            let m = kind.make(&mut rng);
            let u = common::of(&m);
            assert_eq!(u.text, t.text, "{}\n{}\n{}", kind.name, first.text, m.text);
            assert_eq!(u.id, t.id);
        }
        if let Some(other) = seen.insert(t.id.0, kind.name) {
            panic!("{} and {other} share {}", kind.name, t.text);
        }
    }
    assert_eq!(seen.len(), KINDS.len());
}

/// In every place where an outcome can stand.
#[test]
fn opposite_outcomes_stay_apart() {
    for (a, b) in [
        ("failed", "accepted"),
        ("allow", "block"),
        ("ALLOWED", "DENIED"),
        ("up", "down"),
        ("success", "failure"),
        ("opened", "closed"),
        ("true", "false"),
        ("enabled", "disabled"),
        ("connected", "disconnected"),
        ("on", "off"),
    ] {
        for form in [
            "service X on eth0",
            "action=X src=192.0.2.1",
            "zzz=X src=192.0.2.1",
            "zzz=\"X\"",
            "zzz=\"port 3 is X now\"",
            "msg=\"port 3 is X now\"",
            "{\"action\":\"X\"}",
            "{\"zzz\":\"X\"}",
            "{\"zzz\":\"it is X now\"}",
            "{\"zzz\":X}",
            "{\"zzz\":[\"X\"]}",
            "CEF:0|Example|Box|1.0|7|Change|3|act=X src=192.0.2.1",
            "CEF:0|Example|Box|1.0|7|Change|3|cs1=it is X now src=192.0.2.1",
            "CEF:0|Example|Box|1.0|7|X|3|src=192.0.2.1",
        ] {
            // Whatever names the caller found, these words stay.
            for name in [a, b, "eth0"] {
                let f = [("user", name), ("host", name)];
                let (x, y) = (
                    with(&form.replace('X', a), &f),
                    with(&form.replace('X', b), &f),
                );
                assert_ne!(x, y, "{form} with {a} and {b}, name {name}");
            }
        }
    }
}

#[test]
fn numbers_that_are_codes_stay() {
    for kept in [
        "Event ID 4625",
        "Event ID: 4625",
        "EventID=4625",
        "\"event_id\":4625",
        "\"event_id\":\"4625\"",
        "Rule: 5710",
        "rule id 100010",
        "exit code 1",
        "exit status 255",
        "error -5",
        "Logon Type: 10",
        "level 12",
        "Status: 0xc000006d",
        "proto=17",
        "CVE-2026-12345",
        "%ASA-6-302013",
        "KB5034441",
        "eth0 ssh2 sha256 x86",
    ] {
        assert_eq!(text(kept), kept);
    }
    for (message, expected) in [
        ("port 443", "port <n>"),
        ("pid 4625", "pid <n>"),
        ("status 200 in 35 ms", "status 200 in <n> ms"),
        ("took 35ms, 99.5% of 1.5GB", "took <n>ms, <n>% of <n>GB"),
        ("offset -5 or +5", "offset <n> or <n>"),
        ("nginx/1.24.0 started", "nginx/<n> started"),
        ("code 123456789", "code <n>"),
        ("status 1.5", "status <n>"),
        ("session-4711.scope", "session-<n>.scope"),
        ("job12345", "job<n>"),
        ("HTTP/1.1\" 999 5", "HTTP/<n>\" <n> <n>"),
    ] {
        assert_eq!(text(message), expected);
    }
}

#[test]
fn paths_and_urls() {
    assert_eq!(
        text("open /srv/data/550e8400-e29b-41d4-a716-446655440000/7 failed"),
        "open /srv/data/<uuid>/<n> failed"
    );
    assert_ne!(text("read /etc/shadow"), text("read /etc/hosts"));
    assert_eq!(
        text("fetch https://192.0.2.1:8443/a?id=5&name=zed"),
        "fetch https://<ip>:<n>/a?id=<v>&name=<v>"
    );
}

#[test]
fn names_are_whole_words_and_longest_first() {
    let f = &[("srcuser", "root"), ("hostname", "root-server")];
    assert_eq!(
        with("root on root-server used chroot and root.", f),
        "<user> on <host> used chroot and <user>."
    );
    assert_eq!(
        with("bob-laptop my_bob", &[("user", "bob")]),
        "bob-laptop my_bob"
    );
    assert_eq!(
        with("LAB\\bob bob@example.com /home/bob/x", &[("user", "bob")]),
        "LAB\\<user> <user>@example.com /home/<user>/x"
    );
    // Too short, common, an outcome, or without a letter.
    for name in [
        "a", "to", "the", "Password", "failed", "1000", "---", "", "  ",
    ] {
        let m = "the password for a user failed to match ---";
        assert_eq!(with(m, &[("user", name)]), text(m), "{name:?}");
    }
    // Fields that hold no name are ignored.
    let m = "policy quarantine applied";
    assert_eq!(with(m, &[("action", "quarantine")]), m);
    // An address in a host field stays an address.
    assert_eq!(
        with("from 192.0.2.7", &[("host", "192.0.2.7")]),
        "from <ip>"
    );
    // Letters outside ASCII.
    assert_eq!(
        with(
            "Büro-Gerät Süd ist da",
            &[("device_name", "Büro-Gerät Süd")]
        ),
        "<device> ist da"
    );
}

#[test]
fn a_user_named_like_an_outcome_does_not_merge_outcomes() {
    let failed = with("Failed password for Failed", &[("user", "Failed")]);
    let accepted = with("Accepted password for Accepted", &[("user", "Accepted")]);
    assert_ne!(failed, accepted);
    // Nor does one hide the value or the key of an action.
    assert_eq!(
        with("action=quarantine", &[("user", "quarantine")]),
        "action=quarantine"
    );
    assert_eq!(with("action=deny", &[("user", "action")]), "action=deny");
}

#[test]
fn equal_values_in_two_fields_get_one_role() {
    let a = with("atlas from atlas", &[("host", "atlas"), ("user", "atlas")]);
    let b = with("atlas from atlas", &[("user", "atlas"), ("host", "atlas")]);
    assert_eq!(a, "<user> from <user>");
    assert_eq!(a, b);
}

#[test]
fn literal_text_cannot_pose_as_a_mask() {
    let real = with("login of zora from 192.0.2.1", &[("user", "zora")]);
    assert_eq!(real, "login of <user> from <ip>");
    for posing in [
        "login of <user> from <ip>",
        "login of <user> from 192.0.2.1",
        "login of <<user> from <ip>",
        "login of zora from <ip>",
    ] {
        assert_ne!(text(posing), real, "{posing}");
    }
    assert_eq!(text("<ip>"), "<<ip>");
    assert_eq!(text("<192.0.2.1>"), "<<<ip>>");
    assert_eq!(text("a <cut>"), "a <<cut>");
    // A decoded name that looks like a mask is a name like any other.
    assert_eq!(
        with("login of <ip> now", &[("user", "<ip>")]),
        "login of <user> now"
    );
}

#[test]
fn cef_values_hold_spaces_and_end_at_the_next_key() {
    assert_eq!(
        text(
            "CEF:0|Example|Box|9.1.2|400|Client Seen|3|UNIFIclientAlias=Old Up Stairs TV UNIFIhost=The Attic act=blocked note=x\\=y z empty= last=Two Words"
        ),
        "CEF:0|Example|Box|<v>|400|Client Seen|3|UNIFIclientAlias=<v> UNIFIhost=<v> act=blocked note=<v> empty= last=<v>"
    );
    // Not a header: too few bars, or too far into the line.
    assert_eq!(text("CEF:0|a|b k=c d"), "CEF:<n>|a|b k=<v> d");
}

#[test]
fn quotes_that_do_not_close() {
    assert_eq!(text("a=\"b c action=deny"), "a=\"<v> c action=deny");
    assert_eq!(text("{\"a\":\"b c"), "{\"a\":\"<v> c");
    assert_eq!(text("a='x \\' y' b"), "a='<v>' b");
}

#[test]
fn white_space_is_one_space() {
    assert_eq!(text("  a \t b\r\n\r\nc  "), "a b c");
    assert_eq!(text(""), "");
}
