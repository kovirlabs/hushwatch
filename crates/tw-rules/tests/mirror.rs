//! The mirror scenario of `tw-testgen`, as the pinned Zeek and Suricata write
//! it with the sensor's own settings, and as the gateway reports it.

use std::path::{Path, PathBuf};
use std::process::Command;
use tw_event::{Event, Source};
use tw_ingest::{Format, Tally, read};
use tw_key::{Config as KeyConfig, keys};
use tw_rules::{Config, Detection, Rules};
use tw_testgen::mirror::{HOSTS, LAMP_MAC, SWEEPER, VLANS, mirror};
use tw_testgen::{T0, flowlanes_events, json_lines};

const ZEEK: &str =
    "zeek/zeek@sha256:3e411089767bdcb3c5e6c07c1326d8bbad95a7a5515c7fc345ca48373ca66366";
const SURICATA: &str =
    "jasonish/suricata@sha256:d5a3a1785299ab40918d465e54fedf8e3afeeedba76bb64b0cc74dbc20bda2c3";

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn load(dir: &Path, files: &[(Format, &str)]) -> Vec<Event> {
    let mut events = Vec::new();
    let mut tally = Tally::default();
    for (f, name) in files {
        let r = std::fs::File::open(dir.join(name)).unwrap();
        let c = read(*f, std::io::BufReader::new(r), |e| events.push(e)).unwrap();
        let bad = c.rejects.keys().find(|k| !k.starts_with("skipped:"));
        assert_eq!(bad, None, "{name}");
        tally.add(f.source(), &c);
    }
    assert!(tally.balanced());
    events
}

const FILES: [(Format, &str); 7] = [
    (Format::Flowlanes, "flowlanes.json"),
    (Format::ZeekConn, "zeek/conn.log"),
    (Format::ZeekDns, "zeek/dns.log"),
    (Format::ZeekDhcp, "zeek/dhcp.log"),
    (Format::ZeekStats, "zeek/stats.log"),
    (Format::ZeekCaptureLoss, "zeek/capture_loss.log"),
    (Format::SuricataEve, "suricata/eve.json"),
];

fn detect(events: &[Event]) -> (Vec<Detection>, Rules) {
    // The documentation networks are the inside here.
    let mut r = Rules::new(
        Config::parse(
            "internal = ['192.0.2.0/24', '198.51.100.0/24', '2001:db8::/32']
             [host_sweep]\nthreshold = 10\nwindow_secs = 60
             [port_sweep]\nthreshold = 10\nwindow_secs = 60",
        )
        .unwrap(),
    );
    let mut found: Vec<_> = events
        .iter()
        .flat_map(|e| r.see(e, T0 + 60_000_000))
        .collect();
    found.extend(r.finish());
    (found, r)
}

fn check(dir: &Path) {
    let events = load(dir, &FILES);
    let lamp = LAMP_MAC.map(|b| format!("{b:02x}")).join(":");

    // The ids computed here are the ones the tools write.
    let reported: Vec<_> = events
        .iter()
        .filter_map(|e| keys(e, KeyConfig::default()).reported_matches)
        .collect();
    assert!(reported.len() > 50 && reported.iter().all(|m| *m));

    let dhcp: Vec<_> = events.iter().filter_map(|e| e.dhcp.as_ref()).collect();
    assert_eq!(dhcp.len(), 1);
    let d = dhcp[0];
    assert_eq!(d.client_mac.unwrap().to_string(), lamp);
    assert_eq!(d.assigned.unwrap().to_string(), "192.0.2.40");
    assert_eq!(d.host_name.as_deref(), Some("lamp"));
    assert_eq!(d.lease_secs, Some(3600));
    assert_eq!(d.messages, ["DISCOVER", "OFFER", "REQUEST", "ACK"]);

    // Both tools know the VLAN, Zeek the hardware addresses too.
    for e in events.iter().filter(|e| e.flow.is_some()) {
        let vlan = e.link.and_then(|l| l.vlan);
        match (e.source, e.kind.as_str()) {
            (Source::Zeek, "conn") => {
                let l = e.link.unwrap();
                assert!(l.src_mac.is_some() && l.dst_mac.is_some());
                assert_eq!(vlan, Some(VLANS[0]));
            }
            (Source::Suricata, _) => assert!(vlan.is_some_and(|v| VLANS.contains(&v))),
            _ => {}
        }
    }

    // Four or five reports of each connection of the sweep, one finding.
    let (found, rules) = detect(&events);
    let found: Vec<_> = found.iter().map(|d| (d.rule, d.entity.as_str())).collect();
    let who = format!("addr:{SWEEPER}");
    assert_eq!(found, [("host_sweep", who.as_str())]);
    let twice = rules.stats().not_used["same_connection"];
    assert!(twice >= 3 * u64::from(HOSTS), "{twice}");

    // Whichever tool is left finds the same, and nothing else.
    for s in [Source::Zeek, Source::Suricata, Source::Flowlanes] {
        let one: Vec<_> = events.iter().filter(|e| e.source == s).cloned().collect();
        let found = detect(&one).0;
        assert_eq!(found.len(), 1, "{s:?}: {found:?}");
        assert_eq!(found[0].entity, who);
    }
}

#[test]
fn generated_inputs_match_the_generator() {
    let (pcap, sweep) = mirror();
    let d = root().join("testdata/r1");
    assert_eq!(std::fs::read(d.join("mirror.pcap")).unwrap(), pcap.bytes);
    let flows = std::fs::read_to_string(d.join("flowlanes.json")).unwrap();
    assert_eq!(flows, json_lines(&flowlanes_events(&sweep)));
}

#[test]
fn committed_outputs() {
    check(&root().join("testdata/r1"));
}

#[test]
fn live_replay() {
    if std::env::var("HUSHWATCH_SKIP_LIVE").is_ok_and(|v| v == "1") {
        eprintln!("HUSHWATCH_SKIP_LIVE=1: live replay skipped");
        return;
    }
    let out = Path::new(env!("CARGO_TARGET_TMPDIR")).join("r1-live");
    let _ = std::fs::remove_dir_all(&out);
    for d in ["zeek", "suricata"] {
        std::fs::create_dir_all(out.join(d)).unwrap();
    }
    for f in ["mirror.pcap", "flowlanes.json"] {
        std::fs::copy(root().join("testdata/r1").join(f), out.join(f)).unwrap();
    }
    let mount = |p: &Path, at: &str| {
        let p = p.canonicalize().unwrap().display().to_string();
        format!("{}:{at}", p.trim_start_matches(r"\\?\"))
    };
    let data = mount(&out, "/data");
    let script = mount(
        &root().join("deploy/sensor/hushwatch.zeek"),
        "/hushwatch.zeek:ro",
    );
    let common = [
        "run",
        "--rm",
        "--memory",
        "1g",
        "--network",
        "none",
        "-v",
        &data,
    ];
    let zeek = [
        "-v",
        &script,
        "-w",
        "/data/zeek",
        ZEEK,
        "zeek",
        "-C",
        "-r",
        "/data/mirror.pcap",
        "/hushwatch.zeek",
        "Log::default_rotation_interval=0secs",
    ];
    let suricata = [
        "--entrypoint",
        "suricata",
        SURICATA,
        "-r",
        "/data/mirror.pcap",
        "-l",
        "/data/suricata",
        "-k",
        "none",
        "-S",
        "/dev/null",
        "--runmode",
        "single",
        "--set",
        "outputs.1.eve-log.community-id=true",
    ];
    for args in [&zeek[..], &suricata[..]] {
        let o = Command::new("docker")
            .args(common)
            .args(args)
            .output()
            .expect("docker not found: install it or set HUSHWATCH_SKIP_LIVE=1");
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    }
    check(&out);
}
