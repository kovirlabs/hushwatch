//! Some features of `serde_json` give a meaning of their own to an object whose
//! first name is one of theirs (`raw_value`, `arbitrary_precision`). Lines come
//! from strangers, and a feature that any crate or dependency turns on holds
//! for the whole program. These tests fail if that happens.

use serde_json::{Value, json};
use tw_ingest::{Format, object, read_line};

const NAMES: [&str; 2] = [
    "$serde_json::private::RawValue",
    "$serde_json::private::Number",
];

#[test]
fn no_name_in_a_line_has_a_meaning_of_its_own() {
    for name in NAMES {
        for value in [
            json!(7),
            json!("{no json"),
            json!("8"),
            json!(r#"{"rule":{"id":"1"}}"#),
            json!({"a": 1}),
        ] {
            for line in [
                format!(r#"{{"{name}":{value}}}"#),
                format!(r#"{{"{name}":{value},"b":2}}"#),
                format!(r#"{{"b":2,"{name}":{value}}}"#),
                format!(r#"{{"a":[{{"{name}":{value},"b":2}}]}}"#),
            ] {
                let read = object(&line).map(|v| v.to_string());
                assert_eq!(read.ok().as_deref(), Some(&*line));
            }
        }
    }
}

#[test]
fn an_alert_cannot_be_hidden_behind_such_a_name() {
    for name in NAMES {
        for value in [json!(7), json!("{no json"), json!("{}")] {
            let line = format!(
                r#"{{"{name}":{value},"timestamp":"2026-12-24T12:00:00.000+0000","rule":{{"id":"100102"}},"data":{{"{name}":{value},"srcip":"192.0.2.1"}}}}"#
            );
            let e = read_line(Format::WazuhAlerts, &line);
            let e = e.unwrap_or_else(|r| panic!("{}: {line}", r.reason()));
            assert_eq!(e.raw["rule"]["id"], "100102");
            assert_eq!(e.raw["data"]["srcip"], "192.0.2.1");
        }
    }
}

/// Strings in strings, each with more nesting. If they were parsed too, each
/// would start with a fresh limit on depth.
fn chain(levels: usize) -> String {
    let mut s = String::from("1");
    for _ in 0..levels {
        let inner = Value::from(s);
        s = "[".repeat(120) + &format!(r#"{{"{}":{inner}}}"#, NAMES[0]) + &"]".repeat(120);
    }
    format!(r#"{{"a":{s}}}"#)
}

fn depth(v: &Value) -> usize {
    match v {
        Value::Array(a) => 1 + a.iter().map(depth).max().unwrap_or(0),
        Value::Object(o) => 1 + o.values().map(depth).max().unwrap_or(0),
        _ => 0,
    }
}

/// In a process of its own, because the stack may not be enough.
#[test]
fn strings_in_strings_do_not_add_to_the_depth() {
    const CHILD: &str = "HUSHWATCH_TEST_CHAIN";
    if std::env::var_os(CHILD).is_some() {
        // As long as a line may be.
        let line = (1..).map(chain).take_while(|l| l.len() < 1 << 20).last();
        let line = line.unwrap();
        let v = object(&line).expect("the line is JSON");
        println!("{} bytes, depth {}", line.len(), depth(&v));
        assert_eq!(depth(&v), 122);
        return;
    }
    let out = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "strings_in_strings_do_not_add_to_the_depth",
            "--nocapture",
        ])
        .env(CHILD, "1")
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout) + String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{}\n{text}", out.status);
}
