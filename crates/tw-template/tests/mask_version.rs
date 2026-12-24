//! Fails when the masks change without a new `MASK_VERSION`.
//!
//! `data/mask-versions.txt` has one line for each version:
//! `<version> <lists> <source> <templates>`, where
//!
//! - `lists` is a hash of all word lists and limits,
//! - `source` is a hash of the code of `masks.rs` and `scan.rs`, without
//!   comments, white space and tests,
//! - `templates` is a hash of the templates of many generated messages.

mod common;

use sha1::{Digest, Sha1};
use tw_template::{Field, MASK_VERSION, mask_tables, template};
use tw_testgen::message::{KINDS, Rng};

/// The kinds that existed when version 1 was recorded, so that a new kind in
/// `tw-testgen` changes nothing here.
const RECORDED_KINDS: usize = 45;

const RECORD: &str = include_str!("data/mask-versions.txt");

fn hex(h: Sha1) -> String {
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

/// The code without comments, white space and the test module.
fn code(source: &str) -> String {
    let code = source.split("#[cfg(test)]").next().unwrap_or(source);
    code.lines()
        .filter(|l| !l.trim_start().starts_with("//"))
        .flat_map(|l| l.chars().filter(|c| !c.is_whitespace()))
        .collect()
}

fn fingerprints() -> [String; 3] {
    let mut lists = Sha1::new();
    lists.update(mask_tables());

    let mut source = Sha1::new();
    source.update(code(include_str!("../src/masks.rs")));
    source.update(code(include_str!("../src/scan.rs")));

    let mut templates = Sha1::new();
    let mut rng = Rng::new(4);
    for _ in 0..40 {
        for kind in &KINDS[..RECORDED_KINDS] {
            let m = kind.make(&mut rng);
            templates.update(common::of(&m).text);
            // The same words in another order meet other rules.
            let mut words: Vec<&str> = m.text.split(' ').collect();
            for i in (1..words.len()).rev() {
                words.swap(i, rng.range(0, i as u64) as usize);
            }
            let f: Vec<Field<'_>> = common::fields(&m);
            templates.update(template(&words.join(" "), &f).text);
        }
    }
    [hex(lists), hex(source), hex(templates)]
}

#[test]
fn a_changed_mask_list_has_a_new_version() {
    let now = fingerprints();
    let lines: Vec<Vec<&str>> = RECORD
        .lines()
        .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
        .map(|l| l.split_whitespace().collect())
        .collect();
    for (n, l) in lines.iter().enumerate() {
        assert_eq!(l.len(), 4, "line of version {}", n + 1);
        assert_eq!(l[0], (n + 1).to_string(), "versions count up from 1");
    }
    let expected = format!("{MASK_VERSION} {}", now.join(" "));
    let last = lines.last().expect("at least one version");
    assert_eq!(
        last[0],
        MASK_VERSION.to_string(),
        "add the line:\n{expected}"
    );
    if last[1] != now[0] || last[3] != now[2] {
        panic!(
            "The masks give other templates than version {MASK_VERSION} did (or an old\n\
             kind in tw-testgen was changed: then change it back).\n\
             Raise MASK_VERSION in src/masks.rs, keep the old lines of\n\
             tests/data/mask-versions.txt, and add the line this test then prints."
        );
    }
    assert_eq!(
        last[2], now[1],
        "The code of the masks changed. If it can give any message another\n\
         template, raise MASK_VERSION. Only if it cannot, replace the line by:\n{expected}"
    );
}
