//! The command-line tool.

use std::path::Path;
use std::process::Command;

fn run(args: &[&str]) -> (bool, String) {
    let o = Command::new(env!("CARGO_BIN_EXE_tw-profile"))
        .args(args)
        .output()
        .unwrap();
    let text = [o.stdout, o.stderr].concat();
    (o.status.success(), String::from_utf8(text).unwrap())
}

#[test]
fn check_own_and_list() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("profiles");
    let dir = dir.to_str().unwrap();
    let (ok, said) = run(&["check"]);
    assert!(ok && said.contains("all right"), "{said}");
    assert_eq!(run(&["check", dir]), (ok, said));
    let (ok, said) = run(&["list"]);
    assert!(
        ok && said.contains("camera\tnever\tcamera-no-telnet\tjob\t"),
        "{said}"
    );

    let d = tempfile::tempdir().unwrap();
    let own = d.path().join("own.toml");
    let path = own.to_str().unwrap();
    let text = "schema = 1\nlayer = \"owner\"\n[[off]]\nrule = \"camera-no-telnet\"\nreason = \"old one\"\nfor = { kind = \"boat\" }\n";
    std::fs::write(&own, text).unwrap();
    let (ok, said) = run(&["own", path]);
    assert!(
        ok && said.contains("warning: ") && said.contains("1 turned off"),
        "{said}"
    );
    std::fs::write(&own, text.replace("telnet", "telnot")).unwrap();
    let (ok, said) = run(&["own", path, dir]);
    assert!(
        !ok && said.contains("never was a rule camera-no-telnot"),
        "{said}"
    );
    // It only reads.
    assert_eq!(
        std::fs::read_to_string(&own).unwrap(),
        text.replace("telnet", "telnot")
    );

    for bad in [&[][..], &["check", "a", "b"], &["else"], &["own"]] {
        let (ok, said) = run(bad);
        assert!(!ok && said.contains("tw-profile check"), "{said}");
    }
    let (ok, said) = run(&["check", d.path().to_str().unwrap()]);
    assert!(!ok && said.contains("does not belong here"), "{said}");
}
