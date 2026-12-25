//! Each format, with lines as they should be and lines as they should not.

mod common;
use common::*;
use std::collections::BTreeMap;
use tw_marks::{Format, Report, Settings, check};

fn report(format: Format, s: impl AsRef<[u8]>) -> Report {
    check(&settings(&[("x", format)]), s.as_ref(), NOW).unwrap()
}

fn sums(r: &Report) {
    let not: u64 = r.not_used.values().sum();
    let bad: u64 = r.unreadable.values().sum();
    assert_eq!(r.entries, r.used + not + bad, "{r:?}");
}

/// The marks of a list, as `kind` and number.
fn kinds(format: Format, s: &str) -> BTreeMap<&'static str, u32> {
    let (_l, m) = with(settings(&[("x", format)]), s);
    m.status(NOW).lists[0].kinds.clone()
}

const MD5: &str = "0123456789abcdef0123456789abcdef";
const SHA1: &str = "0123456789abcdef0123456789abcdef01234567";

#[test]
fn threatfox_csv() {
    let sha256 = "ab".repeat(32);
    let s = threatfox(&[
        ("192.0.2.1:8443", "ip:port"),
        ("[2001:db8::1]:8443", "ip:port"),
        ("bad.example", "domain"),
        ("http://bad.example/x", "url"),
        ("https://192.0.2.7/x", "url"),
        (MD5, "md5_hash"),
        (SHA1, "sha1_hash"),
        (&sha256, "sha256_hash"),
        ("a@bad.example", "envelope_from"),
    ]);
    let r = report(Format::ThreatfoxCsv, &s);
    sums(&r);
    assert_eq!((r.entries, r.used, r.not_used["other_kind"]), (9, 8, 1));
    let k = kinds(Format::ThreatfoxCsv, &s);
    let want = [
        ("address_port", 2),
        ("port_of_address", 2),
        ("domain", 1),
        ("url", 1),
        ("url_name", 1),
        ("url_address", 1),
        ("file", 3),
    ];
    assert_eq!(k, BTreeMap::from(want));
}

#[test]
fn columns_are_found_by_their_names() {
    // An older heading, without `is_compromised`, and another order.
    let s = "# \"ioc_type\",\"new_column\",\"ioc_value\",\"first_seen_utc\",\"confidence_level\"\n\
             \"domain\", \"x\", \"bad.example\", \"2026-12-24 12:00:00\", \"50\"\n";
    assert_eq!(report(Format::ThreatfoxCsv, s).used, 1);
    // Without the kind a list could only be guessed at, and without any heading, too.
    for s in [
        "# \"ioc_value\"\n\"bad.example\"\n",
        &fox("bad.example", "domain", 100),
    ] {
        let r = check(&settings(&[("x", Format::ThreatfoxCsv)]), s.as_bytes(), NOW);
        assert!(r.is_err());
    }
    // Without the port, an entry would be about the whole machine.
    let s = "# Firstseen,DstIP\n2026-12-20 10:00:00,192.0.2.1\n";
    let set = settings(&[("x", Format::SslblAddressCsv)]);
    assert!(check(&set, s.as_bytes(), NOW).is_err());
}

#[test]
fn threatfox_json() {
    let s = r#"{"query_status": "ok", "data": [
        {"id": "41", "ioc": "bad.example", "ioc_type": "domain", "malware_printable": "Made Up",
         "confidence_level": 50, "first_seen": "2026-12-08 13:36:27 UTC", "last_seen": null, "tags": ["a"]},
        {"id": "42", "ioc": "192.0.2.1:8443", "ioc_type": "ip:port", "confidence_level": "100", "first_seen": "2026-12-08 13:36:27 UTC"},
        {"id": "43", "ioc": "bad\u0000.example", "ioc_type": "domain"},
        {"id": "44", "ioc": 5}, 7,
        {"id": "45", "ioc": "bad2.example", "ioc_type": "domain", "first_seen": "yesterday"}]}"#;
    let r = report(Format::ThreatfoxJson, s);
    sums(&r);
    assert_eq!((r.entries, r.used, r.marks), (6, 2, 3));
    assert_eq!(
        r.unreadable,
        BTreeMap::from([("columns", 2), ("control_character", 1), ("date", 1)])
    );
    let set = settings(&[("x", Format::ThreatfoxJson)]);
    for bad in [
        &s[..s.len() - 3],
        r#"{"query_status": "unknown_auth_key"}"#,
        r#"{"query_status": "illegal_days", "data": []}"#,
        r#"{"data": []}"#,
        "[]",
        "",
        "<html>",
        &"[".repeat(100_000),
    ] {
        assert!(check(&set, bad.as_bytes(), NOW).is_err());
    }
}

#[test]
fn urlhaus_csv() {
    let s = "# abuse.ch URLhaus, made up\n#\n\
        # id,dateadded,url,url_status,last_online,threat,tags,urlhaus_link,reporter\n\
        \"3\",\"2026-12-24 10:00:00\",\"http://192.0.2.9:4000/i\",\"online\",\"2026-12-25 10:00:00\",\"malware_download\",\"elf,x\",\"https://urlhaus.example/3\",\"nobody\"\n\
        \"2\",\"2026-12-24 10:00:00\",\"https://bad.example/a,\"\"b\"\"\",\"offline\",\"\",\"malware_download\",\"None\",\"https://urlhaus.example/2\",\"nobody\"\n\
        \"1\",\"2026-12-24 10:00:00\",\"ftp://bad.example/a\",\"offline\",\"\",\"malware_download\",\"None\",\"\",\"nobody\"\n";
    let r = report(Format::UrlhausCsv, s);
    sums(&r);
    assert_eq!((r.entries, r.used, r.unreadable["url"]), (3, 2, 1));
    let want = [("url", 1), ("url_name", 1), ("url_address", 1)];
    assert_eq!(kinds(Format::UrlhausCsv, s), BTreeMap::from(want));
}

#[test]
fn feodo_and_sslbl() {
    let feodo = "# made up\n\"first_seen_utc\",\"dst_ip\",\"dst_port\",\"c2_status\",\"last_online\",\"malware\"\n\
        \"2021-01-17 07:44:46\",\"192.0.2.1\",\"8080\",\"online\",\"2026-12-25\",\"Made Up\"\n\
        \"2021-01-17 07:44:46\",\"192.0.2.1\",\"0\",\"online\",\"2026-12-25\",\"Made Up\"\n";
    let r = report(Format::FeodoCsv, feodo);
    assert_eq!((r.used, r.unreadable["port"], r.marks), (1, 1, 2));
    // The heading alone: that is how this list looks at this time.
    let empty = &feodo[..feodo.find("\"2021").unwrap()];
    assert_eq!(report(Format::FeodoCsv, empty), Report::default());

    let ip = "# Firstseen,DstIP,DstPort\r\n2026-12-20 10:00:00,192.0.2.1,443\r\n2026-12-20 10:00:00,192.0.2.300,443\r\n";
    let r = report(Format::SslblAddressCsv, ip);
    assert_eq!((r.used, r.unreadable["address"]), (1, 1));

    let cert = format!(
        "# Listingdate,SHA1,Listingreason\n2015-01-01 10:00:00,{SHA1},Made Up C&C\n2015-01-01 10:00:00,{MD5},x\n"
    );
    let r = report(Format::SslblCertificateCsv, &cert);
    assert_eq!((r.used, r.unreadable["hash"]), (1, 1));

    let ja3 = format!(
        "# ja3_md5,Firstseen,Lastseen,Listingreason\n{MD5},2017-07-14 18:08:15,2019-07-27 20:42:54,Made Up\n"
    );
    assert_eq!(report(Format::SslblJa3Csv, &ja3).used, 1);
}

#[test]
fn plain_lists() {
    let r = report(
        Format::Addresses,
        "# made up\n192.0.2.1\n192.0.2.2:8443\n2001:db8::1\n::ffff:192.0.2.1\n010.1.1.1\n",
    );
    sums(&r);
    assert_eq!((r.used, r.repeated, r.unreadable["address"]), (4, 1, 1));
    let r = report(
        Format::Urls,
        "http://bad.example/1\nhttp://bad.example/2\nbad.example\n",
    );
    assert_eq!(
        (r.used, r.marks, r.repeated, r.unreadable["url"]),
        (2, 3, 1, 1)
    );
}

#[test]
fn names_in_all_spellings() {
    let good = [
        "BAD.Example.",
        "bad.example",
        "bad[.]example",
        "Bücher.example",
        "xn--bcher-kva.example",
    ];
    let lines: Vec<_> = good.iter().map(|n| (*n, "domain")).collect();
    let r = report(Format::ThreatfoxCsv, threatfox(&lines));
    assert_eq!((r.used, r.marks, r.repeated, r.refanged), (5, 2, 3, 1));
    let bad = [
        "*.bad.example",
        "bad..example",
        "bad",
        "bad.example/x",
        "bad.example:80",
        "b\u{202e}ad.example",
        "192.0.2.1",
        "bad example",
        "",
    ];
    let lines: Vec<_> = bad.iter().map(|n| (*n, "domain")).collect();
    let r = report(Format::ThreatfoxCsv, threatfox(&lines));
    assert_eq!((r.used, r.unreadable["name"]), (0, bad.len() as u64));
}

#[test]
fn hostile_lines_are_counted_and_harm_no_other() {
    let good = fox("bad.example", "domain", 100);
    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("control_character", good.replace("bad", "b\u{0}ad").into()),
        (
            "control_character",
            good.replace("bad", "b\u{1b}[2Jad").into(),
        ),
        ("not_utf8", [b"\"\xff\xfe\"".as_slice(), b"\n"].concat()),
        ("too_long", format!("\"{}\"\n", "a".repeat(9_000)).into()),
        ("columns", "\"never closed, \"\"\n".into()),
        ("columns", "\"a\", \"b\"\n".into()),
        ("columns", format!("{}\n", ",".repeat(5_000)).into()),
        ("date", good.replace("2026-12-24", "2026-99-99").into()),
        ("confidence", good.replace("\"100\"", "\"101\"").into()),
        ("confidence", good.replace("\"100\"", "\"-1\"").into()),
    ];
    for (why, line) in &cases {
        let last = fox("last.example", "domain", 100);
        let s = [
            threatfox(&[("first.example", "domain")]).as_bytes(),
            line,
            last.as_bytes(),
        ]
        .concat();
        let r = report(Format::ThreatfoxCsv, s);
        sums(&r);
        assert_eq!(
            (r.used, &r.unreadable),
            (2, &BTreeMap::from([(*why, 1)])),
            "{why}"
        );
    }
}

/// `192.0.2.123` that ends too early is `192.0.2.12`, which nobody listed.
#[test]
fn a_cut_line_is_no_entry() {
    let r = report(Format::Addresses, "# made up\n192.0.2.1\n192.0.2.12");
    assert_eq!((r.used, r.marks, r.unreadable["cut"]), (1, 1, 1));
}

#[test]
fn any_place_to_cut_and_any_byte() {
    let s = threatfox(&[
        ("192.0.2.1:8443", "ip:port"),
        ("http://bad.example/ü", "url"),
    ]);
    let set = settings(&[("x", Format::ThreatfoxCsv)]);
    for i in 0..s.len() {
        if let Ok(r) = check(&set, &s.as_bytes()[..i], NOW) {
            sums(&r);
            assert!(r.used < 2);
        }
        let mut b = s.clone().into_bytes();
        for x in [0, b'"', b',', b'\n', 0xff] {
            b[i] = x;
            if let Ok(r) = check(&set, b.as_slice(), NOW) {
                sums(&r);
            }
        }
    }
}

#[test]
fn never_a_hit_is_said() {
    let s = threatfox(&[
        ("192.168.1.1:443", "ip:port"),
        ("127.0.0.1:80", "ip:port"),
        ("[fe80::1]:80", "ip:port"),
        ("224.0.0.251:5353", "ip:port"),
        ("[::ffff:10.0.0.1]:80", "ip:port"),
        ("192.0.2.1:80", "ip:port"),
        ("8.8.8.8:53", "ip:port"),
        ("www.google.com", "domain"),
        ("http://windowsupdate.com/x", "url"),
        ("printer.lan", "domain"),
        ("http://10.0.0.1/x", "url"),
    ]);
    let set = Settings {
        lists: settings(&[("x", Format::ThreatfoxCsv)]).lists,
        ..Settings::default()
    };
    let r = check(&set, s.as_bytes(), NOW).unwrap();
    sums(&r);
    let want = [
        ("popular_name", 2),
        ("private_address", 6),
        ("private_name", 1),
        ("reserved_address", 2),
    ];
    assert_eq!((r.used, r.marks, r.not_used), (0, 0, BTreeMap::from(want)));
}

#[test]
fn too_much_is_refused() {
    let mut set = settings(&[("x", Format::Addresses)]);
    set.max_marks = 10;
    let many = |n: u32| (0..n).map(|i| format!("192.0.2.{i}\n")).collect::<String>();
    assert!(check(&set, many(10).as_bytes(), NOW).is_ok());
    assert!(check(&set, many(11).as_bytes(), NOW).is_err());
    set.max_line = 100;
    set.max_bytes = 100;
    assert!(check(&set, "192.0.2.1\n".repeat(10).as_bytes(), NOW).is_ok());
    assert!(check(&set, std::io::repeat(b'1'), NOW).is_err());
}

#[test]
fn every_format_has_a_name() {
    for f in Format::ALL {
        let v: Format = serde_json::from_value(f.name().into()).unwrap();
        assert_eq!(v, f);
    }
}

/// One entry made to hurt costs only itself.
#[test]
fn hostile_entries_in_json() {
    let good = |n: &str| {
        format!(r#"{{"ioc": "{n}.example.org", "ioc_type": "domain", "first_seen": null}}"#)
    };
    let deep = format!("{}{}", "[".repeat(100_000), "]".repeat(100_000));
    let objects = format!("{}1{}", r#"{"a":"#.repeat(100_000), "}".repeat(100_000));
    let long = "a".repeat(9_000);
    let many = r#""x","#.repeat(100_000);
    let cases = [
        (deep.clone(), "columns"),
        (objects.clone(), "columns"),
        ("[1, 2]".into(), "columns"),
        ("null".into(), "columns"),
        ("true".into(), "columns"),
        ("-1.5e3".into(), "columns"),
        (format!("\"{long}\""), "columns"),
        (
            format!(r#"{{"ioc": {deep}, "ioc_type": "domain"}}"#),
            "columns",
        ),
        (
            format!(r#"{{"ioc": "{long}", "ioc_type": "domain"}}"#),
            "too_long",
        ),
        (
            format!(
                r#"{{"ioc": "a.example.org", "ioc_type": "domain", "malware_printable": "{long}"}}"#
            ),
            "too_long",
        ),
        // What is not needed is skipped, whatever it is.
        (
            format!(
                r#"{{"other": {deep}, "tags": [{many} 1], "{long}": 1, "ioc": "c.example.org", "ioc_type": "domain"}}"#
            ),
            "",
        ),
    ];
    for (i, (entry, why)) in cases.iter().enumerate() {
        let s = format!(
            r#"{{"x": {objects}, "query_status": "ok", "data": [{}, {entry}, {}]}}"#,
            good("a"),
            good("b")
        );
        let r = check(
            &settings(&[("x", Format::ThreatfoxJson)]),
            s.as_bytes(),
            NOW,
        );
        let r = r.unwrap_or_else(|e| panic!("{i}: {e}"));
        sums(&r);
        assert_eq!(r.entries, 3, "{i}");
        let bad = r.unreadable.get(why).copied().unwrap_or(0);
        assert_eq!(
            (r.used, bad),
            if why.is_empty() { (3, 0) } else { (2, 1) },
            "{i}"
        );
    }
    for status in [deep.as_str(), &format!("\"{long}\""), "1", "null"] {
        let s = format!(r#"{{"query_status": {status}, "data": []}}"#);
        assert!(
            check(
                &settings(&[("x", Format::ThreatfoxJson)]),
                s.as_bytes(),
                NOW
            )
            .is_err()
        );
    }
}
