//! Properties over many random inputs. Seeds are fixed, so a failure can be
//! repeated.

mod common;

use tw_template::{Field, MAX_MESSAGE_BYTES, template, template_bytes};
use tw_testgen::message::{KINDS, Message, Rng};

/// A random message with typed holes. `shape` decides the wording, `values`
/// what stands in the holes.
fn composed(shape: &mut Rng, values: &mut Rng) -> Message {
    const WORDS: &[&str] = &[
        "Failed", "accepted", "link", "down", "Up", "for", "peer", "zone", "eth0", "ssh2", "été",
        "<ip>", "<", "(x)", "a|b", "C:\\Temp", "100", "x-y", "\"q\"", "%", "#",
    ];
    const KEYS: &[&str] = &[
        "src",
        "Foo.bar",
        "zz_top",
        "user",
        "UNIFIclientAlias",
        "len",
    ];
    let mut m = Message {
        text: String::new(),
        fields: Vec::new(),
    };
    for _ in 0..shape.range(1, 14) {
        let r = &mut *values;
        let piece = match shape.range(0, 16) {
            0 => r.time_iso(),
            1 => r.time_syslog(),
            2 => r.time_clf(),
            3 => r.ip(),
            4 => r.mac(),
            5 => r.uuid(),
            6 => r.hex(40),
            7 => r.pid().to_string(),
            8 => format!("{}.{}", r.range(0, 999), r.range(0, 999)),
            9 => format!("{}={}", shape.pick(KEYS), r.user()),
            10 => format!("{}=\"{}\"", shape.pick(KEYS), r.device()),
            11 => format!("\"{}\": \"{}\",", shape.pick(KEYS), r.device()),
            12 => {
                let v = r.user();
                m.fields.push(("srcuser", v.clone()));
                v
            }
            13 => {
                let v = r.device();
                m.fields.push(("device_name", v.clone()));
                v
            }
            _ => shape.pick(WORDS).to_string(),
        };
        m.text += &piece;
        m.text += shape.pick(&[" ", ", ", " - ", "; ", " ("]);
    }
    m
}

#[test]
fn other_values_of_the_same_type_give_the_same_number() {
    let mut values = Rng::new(99);
    for seed in 0..20_000 {
        let a = composed(&mut Rng::new(seed), &mut values);
        let b = composed(&mut Rng::new(seed), &mut values);
        let (x, y) = (common::of(&a), common::of(&b));
        assert_eq!(x.text, y.text, "seed {seed}\n{}\n{}", a.text, b.text);
        assert_eq!(x.id, y.id);
    }
}

#[test]
fn the_same_input_gives_the_same_output_in_any_field_order() {
    let mut rng = Rng::new(5);
    for round in 0..200 {
        for kind in KINDS {
            let mut m = kind.make(&mut rng);
            // More fields than are used, equal values, and unknown fields.
            for _ in 0..rng.range(0, 30) {
                let word = m
                    .text
                    .split(' ')
                    .nth(rng.range(0, 12) as usize)
                    .unwrap_or("x")
                    .to_string();
                let name = rng.pick(&["user", "host", "client_alias", "action", "x"]);
                let name = ["user", "host", "client_alias", "action", "x"]
                    .into_iter()
                    .find(|n| *n == name)
                    .expect("one of the list");
                m.fields.push((name, word));
            }
            let first = common::of(&m);
            assert_eq!(first, common::of(&m));
            for i in (1..m.fields.len()).rev() {
                m.fields.swap(i, rng.range(0, i as u64) as usize);
            }
            assert_eq!(first, common::of(&m), "round {round}, {}", kind.name);
        }
    }
}

/// Every `<` starts a known mask or is doubled, and the text stays in
/// proportion to the message.
fn check_output(text: &str, message_bytes: usize) {
    const MASKS: &[&str] = &[
        "<time>", "<user>", "<host>", "<device>", "<path>", "<uuid>", "<mac>", "<sid>", "<ip>",
        "<hash>", "<hex>", "<v>", "<v:", "<n>", "<cut>",
    ];
    assert!(text.len() <= 4 * message_bytes.min(MAX_MESSAGE_BYTES) + 16);
    let mut rest = text;
    while let Some(p) = rest.find('<') {
        rest = &rest[p..];
        let step = if rest.starts_with("<<") {
            2
        } else {
            let m = MASKS.iter().find(|m| rest.starts_with(**m));
            m.unwrap_or_else(|| panic!("no mask at {rest:?}")).len()
        };
        rest = &rest[step..];
    }
}

#[test]
fn random_bytes_never_panic() {
    let mut rng = Rng::new(1);
    for _ in 0..20_000 {
        let len = rng.range(0, 300) as usize;
        let bytes: Vec<u8> = (0..len).map(|_| rng.range(0, 255) as u8).collect();
        let t = template_bytes(&bytes, &[]);
        // An invalid byte grows to the three bytes of U+FFFD.
        check_output(&t.text, 3 * len);
    }
}

/// Pieces that mean something to the scanner, in any order, with names that
/// are pieces of the message.
#[test]
fn hostile_mixtures_never_panic() {
    const PIECES: &[&str] = &[
        "CEF:0|",
        "a|b|c|",
        "|",
        "=",
        "==",
        "a=",
        "user=",
        "msg=",
        "action=",
        "COMMAND=",
        "\"",
        "'",
        "\\",
        "\\\"",
        "\"a\":",
        "\"msg\" : ",
        "[",
        "]",
        "{",
        "}",
        ",",
        ":",
        "::",
        "::1",
        "%",
        "%eth0",
        "-",
        "+",
        ".",
        "..",
        "<",
        ">",
        "<ip>",
        "<<",
        "0x",
        "0x1f",
        "ff:",
        "aa-",
        "1",
        "12",
        "1234",
        "99999999999999999999",
        "2026-",
        "2026-12-04",
        "T",
        "10:00:00",
        ".5",
        "Z",
        " +0100",
        " AM",
        "Dec ",
        "Fri, ",
        "Dec  4 ",
        "S-1-",
        "S-1-5-18",
        "SHA256:",
        "abcdefghijklmnopqrst",
        "192.0.2.",
        "192.0.2.1",
        "status ",
        "Event ID ",
        "HTTP/1.1\" ",
        "GET /",
        "GET ",
        "é",
        "\u{1f600}",
        "\u{0}",
        "\u{feff}",
        " ",
        "\t",
        "\r\n",
        "up",
        "failed",
        "ABC-",
        "x_",
        "\u{202e}",
        "٣",
        "ß",
    ];
    let mut rng = Rng::new(2);
    for _ in 0..100_000 {
        let make = |rng: &mut Rng, most: u64| -> String {
            (0..rng.range(0, most)).map(|_| rng.pick(PIECES)).collect()
        };
        let m = make(&mut rng, 24);
        let (a, b) = (make(&mut rng, 3), make(&mut rng, 3));
        let f = [Field::new("user", &a), Field::new("host", &b)];
        let t = template(&m, &f);
        check_output(&t.text, m.len());
        assert_eq!(t, template(&m, &[f[1], f[0]]));
    }
}

#[test]
fn long_messages_are_cut_between_characters() {
    for piece in [
        "a",
        "é",
        "€",
        "\u{1f600}",
        "word ",
        "1 ",
        "<",
        "a=b ",
        "\"a\":\"b\",",
    ] {
        for shift in 0..5 {
            let m = "x".repeat(shift) + &piece.repeat(3 * MAX_MESSAGE_BYTES / piece.len());
            let t = template(&m, &[]);
            assert!(t.cut && t.text.ends_with(" <cut>"));
            assert!(!t.text.contains('\u{fffd}'), "{piece}");
            check_output(&t.text, m.len());
            assert_eq!(t, template_bytes(m.as_bytes(), &[]), "{piece}");
        }
    }
    let exact = "a".repeat(MAX_MESSAGE_BYTES);
    assert!(!template(&exact, &[]).cut);
    assert!(template(&(exact + "a"), &[]).cut);
    // What stands behind the limit does not matter; that it is there does.
    let head = "word ".repeat(MAX_MESSAGE_BYTES / 5 + 10);
    let (a, b) = (
        template(&format!("{head} one"), &[]),
        template(&format!("{head} two three"), &[]),
    );
    assert_eq!(a, b);
    assert_ne!(a.id, template(&"word ".repeat(100), &[]).id);
}

#[test]
fn bytes_and_text_agree() {
    let mut rng = Rng::new(6);
    for kind in KINDS {
        let m = kind.make(&mut rng);
        let f = common::fields(&m);
        assert_eq!(template(&m.text, &f), template_bytes(m.text.as_bytes(), &f));
    }
}
