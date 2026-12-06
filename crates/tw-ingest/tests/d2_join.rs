//! D2 gate: Zeek, Suricata and Wazuh events for the same flow join on
//! Community ID.
//!
//! Input is the generated scenario in `testdata/d2/` (see
//! `testdata/d2/README.md`): a pcap written by `tw-testgen`, the Zeek and
//! Suricata logs produced by replaying it offline through pinned
//! containers, and generated Wazuh, flowlanes and OpenCanary events for
//! the same flows.
//!
//! - `committed_outputs_join` always runs, on the committed outputs.
//! - `live_replay_joins` re-runs Zeek and Suricata in Docker on the pcap
//!   and checks the fresh outputs the same way. Set
//!   `HUSHWATCH_SKIP_LIVE=1` to skip it (no Docker, CI without images).

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::Command;
use tw_event::{Event, FingerprintKind, Source};
use tw_ingest::{Format, Tally, read};
use tw_key::{Config, EntityId, community_id, keys};
use tw_testgen::{
    GenFlow, flowlanes_events, json_lines, opencanary_events, scenario, wazuh_alerts,
};

/// Pinned images (digests checked 2026-12-06; Zeek 9.0.2, Suricata 8.0.8).
const ZEEK_IMAGE: &str =
    "zeek/zeek@sha256:3e411089767bdcb3c5e6c07c1326d8bbad95a7a5515c7fc345ca48373ca66366";
const SURICATA_IMAGE: &str =
    "jasonish/suricata@sha256:d5a3a1785299ab40918d465e54fedf8e3afeeedba76bb64b0cc74dbc20bda2c3";

fn testdata() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/d2")
}

fn read_file(format: Format, path: &Path, tally: &mut Tally, out: &mut Vec<Event>) {
    let f = std::fs::File::open(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let c = read(format, std::io::BufReader::new(f), |e| out.push(e)).unwrap();
    assert!(c.balanced(), "{}: {c:?}", path.display());
    tally.add(format.source(), &c);
}

/// Reads Zeek logs and `eve.json` from `sensor_dir` and the generated
/// events from `testdata/d2`.
fn load(sensor_dir: &Path) -> (Vec<Event>, Tally) {
    let mut tally = Tally::default();
    let mut events = Vec::new();
    for (f, name) in [
        (Format::ZeekConn, "zeek/conn.log"),
        (Format::ZeekDns, "zeek/dns.log"),
        (Format::ZeekSsl, "zeek/ssl.log"),
        (Format::ZeekHttp, "zeek/http.log"),
        (Format::ZeekSsh, "zeek/ssh.log"),
        (Format::SuricataEve, "suricata/eve.json"),
    ] {
        read_file(f, &sensor_dir.join(name), &mut tally, &mut events);
    }
    let td = testdata();
    for (f, name) in [
        (Format::WazuhAlerts, "wazuh-alerts.json"),
        (Format::Flowlanes, "flowlanes.json"),
        (Format::Opencanary, "opencanary.json"),
    ] {
        read_file(f, &td.join(name), &mut tally, &mut events);
    }
    (events, tally)
}

fn flow_of(g: &GenFlow) -> tw_event::Flow {
    let icmp = g.proto == 1;
    tw_event::Flow {
        src_ip: g.src,
        dst_ip: g.dst,
        proto: g.proto,
        src_port: (!icmp).then_some(g.sport),
        dst_port: (!icmp).then_some(g.dport),
        icmp: icmp.then_some(tw_event::Icmp {
            icmp_type: g.sport as u8,
            code: g.dport as u8,
        }),
    }
}

/// The gate checks, on any set of sensor outputs.
fn check_join(sensor_dir: &Path) {
    let s = scenario();
    let (events, tally) = load(sensor_dir);
    assert!(tally.balanced(), "{tally:?}");

    // Community ID of each generated flow, computed by tw-key.
    let expected: BTreeMap<String, &GenFlow> = s
        .flows
        .iter()
        .map(|g| (community_id(&flow_of(g)).unwrap(), g))
        .collect();
    assert_eq!(
        expected.len(),
        s.flows.len(),
        "flows must have distinct IDs"
    );

    // Group events by computed Community ID; check every reported ID.
    let mut by_id: BTreeMap<String, BTreeMap<Source, Vec<&Event>>> = BTreeMap::new();
    let mut reported = 0;
    for e in &events {
        let k = keys(e, Config::default());
        if e.reported_community_id.is_some() {
            reported += 1;
            assert_eq!(
                k.reported_matches,
                Some(true),
                "{} {} reported {:?}, computed {:?}",
                e.source.name(),
                e.kind,
                e.reported_community_id,
                k.community_id
            );
        }
        if let Some(cid) = k.community_id {
            by_id
                .entry(cid)
                .or_default()
                .entry(e.source)
                .or_default()
                .push(e);
        }
    }
    assert!(
        reported >= 7 + 7,
        "Zeek conn and Suricata flow records report IDs"
    );

    // Every event with a flow belongs to a generated flow.
    for cid in by_id.keys() {
        assert!(expected.contains_key(cid), "unexpected flow {cid}");
    }

    // Per flow: Zeek and Suricata saw it; Wazuh saw the host's TCP flows;
    // flowlanes saw both directions; OpenCanary saw the canary flow.
    for (cid, g) in &expected {
        let seen = by_id
            .get(cid)
            .unwrap_or_else(|| panic!("{} not seen", g.name));
        let n = |src: Source| seen.get(&src).map_or(0, Vec::len);
        assert!(n(Source::Zeek) >= 1, "{}: no Zeek event", g.name);
        assert!(n(Source::Suricata) >= 1, "{}: no Suricata event", g.name);
        assert_eq!(n(Source::Flowlanes), 2, "{}: flowlanes", g.name);
        let wazuh = usize::from(g.image.is_some());
        assert_eq!(n(Source::Wazuh), wazuh, "{}: Wazuh", g.name);
        let canary = usize::from(g.name == "canary");
        assert_eq!(n(Source::Opencanary), canary, "{}: OpenCanary", g.name);
        // Zeek conn reports the ID itself.
        assert!(
            seen[&Source::Zeek]
                .iter()
                .any(|e| e.kind == "conn" && e.reported_community_id.as_deref() == Some(cid)),
            "{}: Zeek conn.log community_id",
            g.name
        );
    }

    // The three-way join the gate names, for each Wazuh event.
    let wazuh_joined = by_id
        .values()
        .filter(|m| {
            m.contains_key(&Source::Wazuh)
                && m.contains_key(&Source::Zeek)
                && m.contains_key(&Source::Suricata)
        })
        .count();
    assert_eq!(wazuh_joined, 4, "HTTP, TLS, SSH and canary flows");

    // Fingerprints are taken from Suricata's fields; JA3S only as a pair.
    let tls = &expected
        .iter()
        .find(|(_, g)| g.name == "tls")
        .map(|(c, _)| by_id[c].clone())
        .unwrap()[&Source::Suricata];
    let tls_ev = tls.iter().find(|e| e.kind == "tls").expect("Suricata tls");
    let ja4 = tls_ev.fingerprint(FingerprintKind::Ja4).expect("ja4");
    let ja3s = tls_ev.fingerprint(FingerprintKind::Ja3s).expect("ja3s");
    let ents: BTreeSet<EntityId> = tw_key::entities(tls_ev).into_iter().collect();
    assert!(ents.contains(&EntityId::tls_server_pair(ja4, ja3s).unwrap()));
    assert!(
        !ents
            .iter()
            .any(|e| matches!(e, EntityId::Fingerprint(FingerprintKind::Ja3s, _)))
    );
    let ssh = events
        .iter()
        .find(|e| e.source == Source::Suricata && e.kind == "ssh")
        .expect("Suricata ssh");
    assert!(ssh.fingerprint(FingerprintKind::Hassh).is_some());
    assert!(ssh.fingerprint(FingerprintKind::HasshServer).is_some());

    // Zeek's ssl.log ServerHello fields (ssl-log-ext loaded).
    let zssl = events
        .iter()
        .find(|e| e.source == Source::Zeek && e.kind == "ssl")
        .expect("Zeek ssl");
    let h = zssl.server_hello.as_ref().expect("server hello");
    assert_eq!(
        h.cipher.as_deref(),
        Some("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256")
    );
    assert_eq!(h.extensions.as_deref(), Some(&[65281, 11, 23, 16][..]));
    assert_eq!(h.alpn.as_deref(), Some("http/1.1"));
}

#[test]
fn generated_inputs_match_the_generator() {
    let s = scenario();
    let td = testdata();
    assert_eq!(std::fs::read(td.join("d2.pcap")).unwrap(), s.pcap.bytes);
    for (name, text) in [
        ("wazuh-alerts.json", json_lines(&wazuh_alerts(&s.flows))),
        ("flowlanes.json", json_lines(&flowlanes_events(&s.flows))),
        ("opencanary.json", json_lines(&opencanary_events(&s.flows))),
    ] {
        assert_eq!(
            std::fs::read_to_string(td.join(name)).unwrap(),
            text,
            "{name}: run `cargo run -p tw-testgen -- testdata/d2`"
        );
    }
}

#[test]
fn committed_outputs_join() {
    check_join(&testdata());
}

fn docker(args: &[&str]) {
    let out = Command::new("docker")
        .args(args)
        .output()
        .expect("docker not found: install it or set HUSHWATCH_SKIP_LIVE=1");
    assert!(
        out.status.success(),
        "docker {}: {}",
        args.join(" "),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn live_replay_joins() {
    if std::env::var("HUSHWATCH_SKIP_LIVE").is_ok_and(|v| v == "1") {
        eprintln!("HUSHWATCH_SKIP_LIVE=1: live Zeek/Suricata replay skipped");
        return;
    }
    let td = testdata().canonicalize().unwrap();
    let out = Path::new(env!("CARGO_TARGET_TMPDIR")).join("d2-live");
    let _ = std::fs::remove_dir_all(&out);
    std::fs::create_dir_all(out.join("zeek")).unwrap();
    std::fs::create_dir_all(out.join("suricata")).unwrap();
    let out = out.canonicalize().unwrap();
    // Paths for Docker on Windows: strip the `\\?\` verbatim prefix.
    let host = |p: &Path| {
        p.display()
            .to_string()
            .trim_start_matches(r"\\?\")
            .to_string()
    };
    let data_mount = format!("{}:/data:ro", host(&td));
    let out_mount = format!("{}:/out", host(&out));

    docker(&[
        "run",
        "--rm",
        "--memory",
        "1g",
        "--network",
        "none",
        "-v",
        &data_mount,
        "-v",
        &out_mount,
        "-w",
        "/out/zeek",
        ZEEK_IMAGE,
        "zeek",
        "-C",
        "-r",
        "/data/d2.pcap",
        "LogAscii::use_json=T",
        "policy/protocols/conn/community-id-logging",
        "policy/protocols/ssl/ssl-log-ext",
    ]);
    docker(&[
        "run",
        "--rm",
        "--memory",
        "1g",
        "--network",
        "none",
        "--entrypoint",
        "suricata",
        "-v",
        &data_mount,
        "-v",
        &out_mount,
        SURICATA_IMAGE,
        "-r",
        "/data/d2.pcap",
        "-l",
        "/out/suricata",
        "-k",
        "none",
        "-S",
        "/data/suricata.rules",
        "--runmode",
        "single",
        "--set",
        "outputs.1.eve-log.community-id=true",
        "--set",
        "app-layer.protocols.tls.ja3-fingerprints=yes",
        "--set",
        "app-layer.protocols.tls.ja4-fingerprints=yes",
        "--set",
        "app-layer.protocols.ssh.hassh=yes",
    ]);
    check_join(&out);
}
