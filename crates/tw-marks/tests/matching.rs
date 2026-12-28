//! What is a hit, how strong it is, and what is none.

mod common;
use common::*;
use serde_json::json;
use tw_event::Event;
use tw_ingest::Format as Line;
use tw_marks::{
    Exchange, Format, Hit, Kind, Matcher, Origin, Settings, Side, Wanted, Way, Worth, worth,
};

fn fox_set() -> Settings {
    settings(&[("fox", Format::ThreatfoxCsv)])
}

fn listed() -> (Lists, Matcher) {
    with(
        fox_set(),
        &threatfox(&[
            ("192.0.2.1:8443", "ip:port"),
            ("192.0.2.2:443", "ip:port"),
            ("[2001:db8::1]:8443", "ip:port"),
            ("bad.example", "domain"),
            ("http://links.example:8080/a?b=c", "url"),
            ("http://192.0.2.3/i", "url"),
        ]),
    )
}

fn all(m: &mut Matcher, e: &Event) -> Vec<String> {
    short(&m.look(e, NOW))
}

#[test]
fn an_address_with_its_port_votes_only_in_a_completed_connection() {
    let (_l, mut m) = listed();
    let cases = [
        ("tcp", DONE, "Vote", Exchange::Completed),
        ("tcp", "S", "Watch", Exchange::Incomplete),
        ("tcp", "Sr", "Watch", Exchange::Incomplete),
        // An answer without content, and content without an answer.
        ("tcp", "ShAFf", "Watch", Exchange::Incomplete),
        ("tcp", "SADFa", "Watch", Exchange::Incomplete),
        ("tcp", "DadA", "Watch", Exchange::Incomplete),
        ("tcp", "SADad", "Watch", Exchange::Incomplete),
        ("tcp", "^ShADad", "Watch", Exchange::Incomplete),
        ("udp", "Dd", "Watch", Exchange::Datagram),
        ("udp", "ShADad", "Watch", Exchange::Datagram),
    ];
    for to in ["192.0.2.1", "2001:db8::1", "::ffff:192.0.2.1"] {
        for (proto, history, want, exchange) in cases {
            let h = m.look(&conn(to, 8443, proto, history), NOW);
            assert_eq!(
                short(&h),
                [format!("address_port {want}")],
                "{to} {history}"
            );
            assert_eq!(
                (h[0].exchange, h[0].side),
                (exchange, Some(Side::Destination))
            );
            assert_eq!(h[0].weaker.is_empty(), want == "Vote");
        }
    }
    let h = &m.look(&conn("192.0.2.1", 8443, "tcp", DONE), NOW)[0];
    assert_eq!(
        (h.mark.as_str(), h.what.as_str(), &*h.list),
        ("192.0.2.1:8443", "Made Up", "fox")
    );
    assert_eq!(
        h.until,
        Some(u32::try_from(T - 86_400 + 30 * 86_400).unwrap())
    );
}

#[test]
fn an_address_alone_is_weaker() {
    let (_l, mut m) = listed();
    // Another port, and a port where one address serves many names.
    let h = m.look(&conn("192.0.2.1", 22, "tcp", DONE), NOW);
    assert_eq!(short(&h), ["address Watch"]);
    assert_eq!(h[0].weaker, ["other_port", "address"]);
    assert_eq!(
        all(&mut m, &conn("192.0.2.2", 443, "tcp", DONE)),
        ["address_web_port Watch"]
    );
    assert_eq!(
        all(&mut m, &conn("192.0.2.3", 80, "tcp", DONE)),
        ["url_host Watch"]
    );
    assert_eq!(all(&mut m, &conn("192.0.2.3", 81, "tcp", DONE)), [""; 0]);
    let (_l, mut m) = with(settings(&[("x", Format::Addresses)]), "192.0.2.1\n");
    assert_eq!(
        all(&mut m, &conn("192.0.2.1", 8443, "tcp", DONE)),
        ["address Watch"]
    );
}

/// Somebody outside calls in. His port says nothing about a service of his.
#[test]
fn from_outside() {
    let (_l, mut m) = listed();
    let v = json!({"ts": 5.0, "uid": "C1", "id.orig_h": "192.0.2.1", "id.orig_p": 8443,
        "id.resp_h": "10.0.0.5", "id.resp_p": 22, "proto": "tcp", "history": DONE});
    let h = m.look(&read(Line::ZeekConn, v), NOW);
    assert_eq!(short(&h), ["address Watch"]);
    assert_eq!(h[0].side, Some(Side::Source));
}

#[test]
fn names() {
    let (_l, mut m) = listed();
    assert_eq!(all(&mut m, &ssl("BAD.example.", true)), ["domain Vote"]);
    assert_eq!(all(&mut m, &ssl("bad.example", false)), ["domain Watch"]);
    let h = m.look(&dns("bad.example"), NOW);
    assert_eq!(
        (short(&h), h[0].exchange),
        (vec!["domain Watch".into()], Exchange::Asked)
    );
    assert_eq!(all(&mut m, &ssl("links.example", true)), ["url_host Watch"]);
    // DTLS is UDP, whatever the log says.
    let v = json!({"ts": 5.0, "uid": "C3", "id.orig_h": "10.0.0.5", "id.orig_p": 5, "id.resp_h": "198.51.100.200",
        "id.resp_p": 443, "version": "DTLSv12", "server_name": "bad.example", "established": true});
    assert_eq!(all(&mut m, &read(Line::ZeekSsl, v)), ["domain Watch"]);
    // QUIC, as Zeek writes it.
    let v = json!({"ts": 5.0, "uid": "C3", "id.orig_h": "10.0.0.5", "id.orig_p": 5, "id.resp_h": "198.51.100.200",
        "id.resp_p": 443, "version": "TLSv13", "server_name": "bad.example", "resumed": false,
        "established": false, "ssl_history": "Cs"});
    assert_eq!(all(&mut m, &read(Line::ZeekSsl, v)), ["domain Watch"]);
    // Asked straight outside.
    let mut e = dns("bad.example");
    e.flow.as_mut().unwrap().dst_ip = "198.51.100.53".parse().unwrap();
    let h = m.look(&e, NOW);
    assert_eq!(
        (short(&h), &*h[0].weaker),
        (vec!["domain Watch".into()], &["only_asked"][..])
    );
    // Who asks over TCP has only asked, too.
    let v = json!({"ts": 5.0, "uid": "C2", "id.orig_h": "10.0.0.5", "id.orig_p": 5, "id.resp_h": "198.51.100.53",
        "id.resp_p": 53, "proto": "tcp", "query": "bad.example", "rcode": 0});
    assert_eq!(all(&mut m, &read(Line::ZeekDns, v)), ["domain Watch"]);
    // A name that looks alike, one above, one under it, one that goes on.
    for n in [
        "notbad.example",
        "example",
        "x.bad.example",
        "bad.example.org",
        "bad-example",
        "ad.example",
        "b.ad.example",
    ] {
        assert_eq!(all(&mut m, &ssl(n, true)), [""; 0], "{n}");
        assert_eq!(all(&mut m, &dns(n)), [""; 0], "{n}");
    }
}

/// A certificate for many customers names all of them.
#[test]
fn names_in_a_certificate_are_no_contact() {
    let (_l, mut m) = listed();
    let v = json!({"ts": 1.0, "fingerprint": "ab".repeat(32), "san.dns": ["bad.example"]});
    assert_eq!(all(&mut m, &read(Line::ZeekX509, v)), [""; 0]);
}

fn http(host: &str, port: u16, uri: &str, status: Option<u16>) -> Event {
    let mut v = json!({"ts": 5.0, "uid": "C4", "id.orig_h": "10.0.0.5", "id.orig_p": 5, "id.resp_h": "192.0.2.3",
        "id.resp_p": port, "host": host, "uri": uri, "method": "GET"});
    if let Some(s) = status {
        v["status_code"] = s.into();
    }
    read(Line::ZeekHttp, v)
}

#[test]
fn links() {
    let (_l, mut m) = listed();
    for host in ["links.example", "Links.Example:8080"] {
        let h = all(&mut m, &http(host, 8080, "/a?b=c", Some(200)));
        assert_eq!(h, ["url Vote", "url_host Watch"], "{host}");
    }
    let h = all(&mut m, &http("links.example", 8080, "/a?b=c", None));
    assert_eq!(h, ["url_host Watch", "url Watch"]);
    let h = all(&mut m, &http("192.0.2.3", 80, "/i", Some(200)));
    assert_eq!(h, ["url Vote", "url_host Watch"]);
    let h = all(
        &mut m,
        &http(
            "x.example",
            3128,
            "http://links.example:8080/a?b=c",
            Some(200),
        ),
    );
    assert_eq!(h, ["url Vote"]);
    for (host, port, uri) in [
        ("links.example", 8080, "/a"),
        ("links.example", 8080, "/a?b=cd"),
        ("links.example", 8080, "/A?b=c"),
        ("links.example", 8081, "/a?b=c"),
    ] {
        assert_eq!(
            all(&mut m, &http(host, port, uri, Some(200))),
            ["url_host Watch"],
            "{uri}"
        );
    }
    assert_eq!(
        all(&mut m, &http("xlinks.example", 8080, "/a?b=c", Some(200))),
        [""; 0]
    );
}

/// A record of Suricata, from inside to a listed address.
fn eve(kind: &str, more: serde_json::Value) -> Event {
    let mut v = json!({"timestamp": "2026-12-25T10:00:00.000000+0000", "flow_id": 1, "event_type": kind,
        "src_ip": "10.0.0.5", "src_port": 50000, "dest_ip": "192.0.2.1", "dest_port": 8443, "proto": "TCP"});
    let to = v.as_object_mut().unwrap();
    to.extend(more.as_object().unwrap().clone());
    read(Line::SuricataEve, v)
}

#[test]
fn suricata() {
    let (_l, mut m) = listed();
    let flow = |a: &str, b: &str| {
        eve(
            "flow",
            json!({"tcp": {"tcp_flags_ts": a, "tcp_flags_tc": b}, "flow": {}}),
        )
    };
    assert_eq!(all(&mut m, &flow("1b", "1b")), ["address_port Vote"]);
    // Nobody answered; answered without content; refused.
    for (a, b) in [("02", "00"), ("12", "12"), ("02", "14"), ("", "")] {
        assert_eq!(all(&mut m, &flow(a, b)), ["address_port Watch"], "{a} {b}");
    }
    let alert = |p: Option<&str>| {
        let mut v = json!({"alert": {"signature": "x"}, "flow": {"pkts_toserver": 3, "pkts_toclient": 3,
            "src_ip": "10.0.0.5", "src_port": 50000, "dest_ip": "192.0.2.1", "dest_port": 8443}});
        if let Some(p) = p {
            v["app_proto"] = p.into();
        }
        eve("alert", v)
    };
    assert_eq!(all(&mut m, &alert(Some("tls"))), ["address_port Vote"]);
    assert_eq!(all(&mut m, &alert(Some("failed"))), ["address_port Watch"]);
    assert_eq!(all(&mut m, &alert(None)), ["address_port Watch"]);
    let e = eve("anomaly", json!({}));
    assert_eq!(m.look(&e, NOW)[0].exchange, Exchange::Unknown);
}

#[test]
fn certificates_fingerprints_and_files() {
    let sha1 = "0123456789abcdef0123456789abcdef01234567";
    let md5 = "0123456789abcdef0123456789abcdef";
    let set = settings(&[
        ("cert", Format::SslblCertificateCsv),
        ("ja3", Format::SslblJa3Csv),
        ("fox", Format::ThreatfoxCsv),
    ]);
    let l = store(set);
    let give = |n, s: String| l.store.offer(n, s.as_bytes(), NOW, false).unwrap();
    give(
        "cert",
        format!("# Listingdate,SHA1,Listingreason\n2015-01-01 10:00:00,{sha1},Made Up C&C\n"),
    );
    give(
        "ja3",
        format!(
            "# ja3_md5,Firstseen,Lastseen,Listingreason\n{md5},2017-07-14 18:08:15,2019-07-27 20:42:54,x\n"
        ),
    );
    give("fox", threatfox(&[(sha1, "sha1_hash")]));
    let ja4 = "t13d1516h2_8daaf6152771_02713d6af862";
    let sha256 = "cd".repeat(32);
    for mark in [format!("ja4:{ja4}"), format!("cert:{sha256}")] {
        let w = Wanted {
            mark: &mark,
            by: "me",
            why: "seen in an attack",
            ..Wanted::default()
        };
        l.store.add(w, NOW).unwrap();
    }
    let mut m = l.store.load(NOW);
    let pairs: Vec<&str> = (0..20).map(|i| &sha1[2 * i..2 * i + 2]).collect();
    let tls = |version: &str| {
        eve(
            "tls",
            json!({"dest_ip": "198.51.100.7", "tls": {"version": version, "sni": "x.example",
            "fingerprint": pairs.join(":"), "ja3": {"hash": md5}, "ja4": ja4}}),
        )
    };
    let want = |w: &str| {
        vec![
            format!("certificate {w}"),
            "ja3 Watch".into(),
            "ja4 Watch".into(),
        ]
    };
    assert_eq!(all(&mut m, &tls("TLS 1.2")), want("Vote"));
    assert_eq!(all(&mut m, &tls("UNDETERMINED")), want("Watch"));
    let v = json!({"ts": 5.0, "uid": "C3", "id.orig_h": "10.0.0.5", "id.orig_p": 5, "id.resp_h": "198.51.100.200",
        "id.resp_p": 443, "version": "TLSv12", "established": true, "cert_chain_fps": [sha256.to_uppercase(), sha1]});
    assert_eq!(all(&mut m, &read(Line::ZeekSsl, v)), ["certificate Vote"]);
    // Nobody knows who called: a server that was asked, or one who puts a file on ours.
    let v = json!({"src_ip": "198.51.100.7", "src_port": 80, "dest_ip": "10.0.0.5", "dest_port": 50000,
        "http": {"hostname": "x.example", "url": "/f", "status": 200}, "app_proto": "http",
        "fileinfo": {"filename": "/f", "state": "CLOSED", "sha1": sha1}});
    assert_eq!(all(&mut m, &eve("fileinfo", v)), ["file Watch"]);
}

#[test]
fn an_attacked_site_is_no_vote_and_an_unsure_entry_is_not_taken_in() {
    let s = format!(
        "{THREATFOX}{}{}{}",
        fox("unsure.example", "domain", 74),
        fox("sure.example", "domain", 75),
        fox("attacked.example", "domain", 100).replace("False", "True")
    );
    let (_l, mut m) = with(fox_set(), &s);
    assert_eq!(m.status(NOW).lists[0].report.not_used["low_confidence"], 1);
    assert_eq!(all(&mut m, &ssl("unsure.example", true)), [""; 0]);
    // 75 and 100 are the same.
    assert_eq!(all(&mut m, &ssl("sure.example", true)), ["domain Vote"]);
    let h = m.look(&ssl("attacked.example", true), NOW);
    assert_eq!(
        (short(&h), &*h[0].weaker),
        (vec!["domain Watch".into()], &["compromised_site"][..])
    );
}

/// Lists stay apart: each has its hit with its own worth, whatever the others say.
#[test]
fn a_mark_on_several_lists() {
    let l = store(settings(&[
        ("a", Format::ThreatfoxCsv),
        ("b", Format::ThreatfoxCsv),
        ("c", Format::ThreatfoxCsv),
    ]));
    let give = |n, s: String, t| l.store.offer(n, s.as_bytes(), t, false).unwrap();
    let entry = threatfox(&[("192.0.2.2:443", "ip:port"), ("bad.example", "domain")]);
    give("a", entry.replace("False", "True"), NOW);
    give("b", entry.clone(), NOW);
    // As good as over.
    give("c", entry.replace("2026-12-24", "2026-11-26"), NOW);
    let w = Wanted {
        mark: "192.0.2.2:443",
        by: "me",
        why: "x",
        ..Wanted::default()
    };
    l.store.add(w, NOW).unwrap();
    let mut m = l.store.load(NOW);
    let show = |h: Vec<Hit>| {
        h.iter()
            .map(|h| format!("{} {:?} {}", h.list, h.worth, h.lists.join("+")))
            .collect::<Vec<_>>()
    };
    let h = show(m.look(&conn("192.0.2.2", 443, "tcp", DONE), NOW));
    // Three lists make no vote, and one vote does not lift the others. Votes come first.
    assert_eq!(
        h,
        [
            "local Vote a+b+c+local",
            "a Watch a+b+c+local",
            "b Watch a+b+c+local",
            "c Watch a+b+c+local"
        ]
    );
    let h = show(m.look(&ssl("bad.example", true), NOW));
    assert_eq!(h, ["b Vote a+b+c", "c Vote a+b+c", "a Watch a+b+c"]);
    // Over on one of them, it is still on the others.
    let h = show(m.look(&conn("192.0.2.2", 443, "tcp", DONE), NOW + 5 * DAY));
    assert_eq!(
        h,
        [
            "local Vote a+b+local",
            "a Watch a+b+local",
            "b Watch a+b+local"
        ]
    );
}

#[test]
fn shared_networks_and_settings() {
    let s = threatfox(&[("192.0.2.1:8443", "ip:port"), ("bad.example", "domain")]);
    let mut set = fox_set();
    set.shared_networks = vec!["192.0.2.0/24".parse().unwrap()];
    let e = conn("192.0.2.1", 8443, "tcp", DONE);
    let (_l, mut m) = with(set.clone(), &s);
    assert_eq!(all(&mut m, &e), [""; 0]);
    assert_eq!(m.status(NOW).counts.off["shared_address"], 1);
    set.feed = [
        (Kind::SharedAddress, Worth::Watch),
        (Kind::Domain, Worth::Watch),
    ]
    .into();
    let (_l, mut m) = with(set, &s);
    assert_eq!(all(&mut m, &e), ["shared_address Watch"]);
    assert_eq!(all(&mut m, &ssl("bad.example", true)), ["domain Watch"]);
}

/// The table as the README has it.
#[test]
fn the_table() {
    use Kind::*;
    for k in Kind::ALL {
        let (feed, local) = match k {
            AddressPort | Domain | Url | Certificate | File => (Worth::Vote, Worth::Vote),
            AddressWebPort => (Worth::Watch, Worth::Vote),
            SharedAddress => (Worth::Off, Worth::Watch),
            Address | UrlHost | Ja3 | Ja4 => (Worth::Watch, Worth::Watch),
        };
        assert_eq!(
            (worth(Origin::Feed, k), worth(Origin::Local, k)),
            (feed, local),
            "{k:?}"
        );
    }
}

#[test]
fn entries_get_old() {
    let (l, mut m) = listed();
    let e = conn("192.0.2.1", 8443, "tcp", DONE);
    // First seen a day before NOW, 30 days for an address, 180 for a name.
    for (days, address, name) in [(0, 1, 1), (28, 1, 1), (29, 0, 1), (178, 0, 1), (179, 0, 0)] {
        let t = NOW + days * DAY;
        assert_eq!(m.look(&e, t).len(), address, "{days}");
        assert_eq!(m.look(&ssl("bad.example", true), t).len(), name, "{days}");
    }
    assert!(m.look(&e, NOW + 29 * DAY - 1_000_000).len() == 1);
    let s = m.status(NOW + 200 * DAY);
    assert_eq!((s.lists[0].live, s.counts.expired), (0, 7));
    // It says nothing about today that an old list is loaded today.
    drop(m);
    let mut m = l.store.load(NOW + 29 * DAY);
    assert_eq!(m.look(&e, NOW + 29 * DAY).len(), 0);
}

/// Lists that only hold what is bad now: an old date in them is no end.
#[test]
fn an_old_entry_of_a_current_list_counts_from_the_fetch() {
    let s = "# Firstseen,DstIP,DstPort\n2020-01-01 00:00:00,192.0.2.1,8443\n";
    let (l, m) = with(settings(&[("x", Format::SslblAddressCsv)]), s);
    let e = conn("192.0.2.1", 8443, "tcp", DONE);
    let count = |mut m: Matcher, d: i64| m.look(&e, NOW + d * DAY).len();
    let load = |d: i64| l.store.load(NOW + d * DAY);
    assert_eq!((count(m, 29), count(load(30), 30)), (1, 0));
    // Nothing has changed at the source: they are still bad.
    l.store.unchanged("x", NOW + 10 * DAY).unwrap();
    assert_eq!((count(load(39), 39), count(load(40), 40)), (1, 0));
}

/// A list with mistakes, or with an attacker's lines in it.
#[test]
fn a_poisoned_list_brands_nobody() {
    let s = threatfox(&[
        ("10.0.0.1:53", "ip:port"),
        ("10.0.0.5:50000", "ip:port"),
        ("[fd00::5]:50000", "ip:port"),
        ("1.1.1.1:443", "ip:port"),
        ("8.8.8.8:53", "ip:port"),
        ("239.255.255.250:1900", "ip:port"),
        ("www.google.com", "domain"),
        ("time.apple.com", "domain"),
        ("nas.lan", "domain"),
        ("http://connectivitycheck.gstatic.com/generate_204", "url"),
        ("2a00:1:2::7", "ip:port"),
        ("bad.example", "domain"),
    ]);
    let set = Settings {
        lists: fox_set().lists,
        internal: vec!["2a00:1:2::/48".parse().unwrap()],
        ..Settings::default()
    };
    let (_l, mut m) = with(set, &s);
    let mut events = vec![
        dns("www.google.com"),
        dns("time.apple.com"),
        dns("nas.lan"),
        ssl("www.google.com", true),
    ];
    for (a, p) in [
        ("10.0.0.1", 53),
        ("1.1.1.1", 443),
        ("8.8.8.8", 53),
        ("239.255.255.250", 1900),
        ("fd00::1", 53),
        ("2a00:1:2::7", 443),
    ] {
        events.push(conn(a, p, "tcp", DONE));
        events.push(conn(a, p, "udp", "Dd"));
    }
    events.push(http(
        "connectivitycheck.gstatic.com",
        80,
        "/generate_204",
        Some(204),
    ));
    for e in &events {
        assert_eq!(all(&mut m, e), [""; 0], "{:?} {:?}", e.flow, e.domains);
    }
    let r = &m.status(NOW).lists[0].report;
    assert_eq!((r.used, r.not_used.values().sum::<u64>()), (1, 11));
}

#[test]
fn the_local_list() {
    let l = store(settings(&[]));
    let add = |mark, under, until| {
        let w = Wanted {
            mark,
            under,
            by: "me",
            why: "attack of\u{1b}[2J May",
            until,
        };
        l.store.add(w, NOW).map(|x| x.0)
    };
    add("bad[.]example", false, None).unwrap();
    add("worse.example", true, Some(T + 100)).unwrap();
    assert_eq!(
        add("192.0.2.2:443", false, None).unwrap().until,
        Some(T + 90 * 86_400)
    );
    add("http://links.example/a", false, None).unwrap();
    let mut m = l.store.load(NOW);
    let h = m.look(&ssl("bad.example", true), NOW);
    assert_eq!(
        (short(&h), h[0].origin),
        (vec!["domain Vote".into()], Origin::Local)
    );
    assert_eq!(
        (h[0].by.as_deref(), h[0].what.contains('\u{1b}')),
        (Some("me"), false)
    );
    assert_eq!(
        all(&mut m, &conn("192.0.2.2", 443, "tcp", DONE)),
        ["address_web_port Vote"]
    );
    // Names under one only where it was said so.
    for (n, want) in [
        ("x.bad.example", 0),
        ("notbad.example", 0),
        ("worse.example", 1),
        ("a.b.worse.example", 1),
        ("notworse.example", 0),
        ("example", 0),
        ("links.example", 0),
    ] {
        assert_eq!(m.look(&ssl(n, true), NOW).len(), want, "{n}");
    }
    assert_eq!(
        m.look(&ssl("a.worse.example", true), NOW + 100_000_000)
            .len(),
        0
    );
    // The mark says what was found, not what is on the list.
    assert_eq!(
        m.look(&ssl("a.worse.example", true), NOW)[0].mark,
        "a.worse.example"
    );
}

#[test]
fn many_names_in_one_event() {
    let (_l, mut m) = listed();
    let mut e = dns("bad.example");
    e.domains = (0..100).map(|i| format!("n{i}.example")).collect();
    e.domains.extend(["bad.example".into(), "a b".into()]);
    assert_eq!(m.look(&e, NOW).len(), 0);
    e.domains.reverse();
    assert_eq!(m.look(&e, NOW).len(), 1);
    let c = m.status(NOW).counts;
    assert_eq!((c.names_over, c.odd_names), (140, 1));
}

#[test]
fn the_status_has_numbers_only() {
    let (l, mut m) = listed();
    let w = Wanted {
        mark: "own.example",
        by: "somebody",
        why: "something",
        ..Wanted::default()
    };
    l.store.add(w, NOW).unwrap();
    l.store.refresh(&mut m, NOW);
    m.look(&ssl("bad.example", true), NOW);
    m.look(&ssl("own.example", true), NOW);
    let s = serde_json::to_string(&m.status(NOW)).unwrap();
    for secret in [
        "192.0.2",
        "2001:db8",
        "bad.example",
        "links",
        "Made Up",
        "own.example",
        "somebody",
        "something",
    ] {
        assert!(!s.contains(secret), "{secret} in {s}");
    }
    assert!(s.contains("\"votes\":{\"domain\":2}"), "{s}");
}

/// Somebody outside can open a connection to a service of the home and say any name in
/// it. That is no visit of a machine inside to a listed place.
#[test]
fn a_stranger_who_calls_in_brands_nobody() {
    let sha1 = "0123456789abcdef0123456789abcdef01234567";
    let l = store(fox_set());
    let s = threatfox(&[
        ("bad.example", "domain"),
        ("http://bad.example/a", "url"),
        ("203.0.113.9:443", "ip:port"),
        (sha1, "sha1_hash"),
    ]);
    l.store.offer("fox", s.as_bytes(), NOW, false).unwrap();
    let ja4 = "t13d1516h2_8daaf6152771_02713d6af862";
    for mark in [
        format!("cert:{sha1}"),
        format!("ja4:{ja4}"),
        "203.0.113.9:8443".into(),
        "203.0.113.9:443".into(),
    ] {
        l.store
            .add(
                Wanted {
                    mark: &mark,
                    by: "me",
                    why: "x",
                    ..Wanted::default()
                },
                NOW,
            )
            .unwrap();
    }
    let mut m = l.store.load(NOW);
    let zeek = |kind, from: &str, to: &str, port: u16| {
        let more = match kind {
            Line::ZeekSsl => {
                json!({"version": "TLSv12", "server_name": "bad.example", "established": true, "cert_chain_fps": [sha1], "ja4": ja4})
            }
            _ => json!({"host": "bad.example", "uri": "/a", "method": "GET", "status_code": 200}),
        };
        let mut v = json!({"ts": 5.0, "uid": "C", "id.orig_h": from, "id.orig_p": 8443, "id.resp_h": to, "id.resp_p": port});
        v.as_object_mut()
            .unwrap()
            .extend(more.as_object().unwrap().clone());
        read(kind, v)
    };
    let suricata = |kind: &str, from: &str, to: &str, began: Option<&str>| {
        let mut v = json!({"timestamp": "2026-12-25T10:00:00.000000+0000", "flow_id": 1, "event_type": kind,
            "src_ip": from, "src_port": 8443, "dest_ip": to, "dest_port": 443, "proto": "TCP", "app_proto": "http",
            "http": {"hostname": "bad.example", "url": "/a", "status": 200, "http_method": "POST"},
            "tls": {"version": "TLS 1.2", "sni": "bad.example", "fingerprint": sha1, "ja4": ja4},
            "alert": {"signature": "x"}, "fileinfo": {"filename": "/a", "sha1": sha1}});
        if let Some(b) = began {
            let (port, other, its) = if b == from {
                (8443, to, 443)
            } else {
                (443, from, 8443)
            };
            v["flow"] = json!({"pkts_toserver": 3, "pkts_toclient": 3, "src_ip": b, "src_port": port, "dest_ip": other, "dest_port": its});
        }
        read(Line::SuricataEve, v)
    };
    let (home, far) = ("10.0.0.5", "203.0.113.9");
    let mut never = vec![];
    // Called from outside, between two at home, and between two strangers.
    for (from, to) in [
        (far, home),
        ("::ffff:203.0.113.9", "::ffff:10.0.0.5"),
        ("10.0.0.6", home),
        (far, "198.51.100.1"),
    ] {
        never.push(zeek(Line::ZeekSsl, from, to, 80));
        never.push(zeek(Line::ZeekHttp, from, to, 80));
        for kind in ["tls", "http", "alert", "fileinfo"] {
            never.push(suricata(kind, from, to, Some(from)));
        }
    }
    // The way back of a call from outside, and events that do not say who began.
    never.push(suricata("alert", home, far, Some(far)));
    never.push(suricata("alert", far, home, None));
    never.push(suricata("fileinfo", far, home, None));
    // He fetches a file from a server at home; and a record that contradicts itself.
    never.push(suricata("fileinfo", home, far, None));
    never.push(suricata("alert", home, far, Some("10.0.0.77")));
    for e in &never {
        let h = m.look(e, NOW);
        assert!(!h.is_empty());
        for h in h {
            assert_eq!(h.worth, Worth::Watch, "{:?} {:?} {h:?}", e.kind, e.flow);
            let why = match h.way {
                Way::Out => panic!("{h:?}"),
                Way::In => "called_from_outside",
                Way::Within => "both_inside",
                Way::Beyond => "both_outside",
                Way::Unknown => "direction_unknown",
            };
            assert!(h.weaker.contains(&why), "{h:?}");
            let f = e.flow.unwrap();
            let at_home =
                [f.src_ip, f.dst_ip].map(|a| a.to_canonical().to_string().starts_with("10."));
            let host = match (h.way, at_home) {
                (Way::Within, _) => "10.0.0.6".parse().ok(),
                (_, [true, false] | [false, true]) => home.parse().ok(),
                _ => None,
            };
            assert_eq!(h.host, host, "{h:?}");
            // His own port says nothing about a service of his.
            assert!(
                h.way != Way::In || h.kind != Kind::AddressPort && h.kind != Kind::AddressWebPort
            );
        }
    }
    // The same out of the home still votes, also on its way back.
    for e in [
        zeek(Line::ZeekSsl, home, far, 80),
        zeek(Line::ZeekHttp, "::ffff:10.0.0.5", "::ffff:203.0.113.9", 80),
        suricata("tls", home, far, Some(home)),
        suricata("http", home, far, Some(home)),
        suricata("alert", home, far, Some(home)),
        suricata("alert", far, home, Some(home)),
    ] {
        assert!(
            m.look(&e, NOW).iter().any(|h| h.worth == Worth::Vote),
            "{:?}",
            e.kind
        );
    }
}
