//! `tw-testgen <dir>`: writes the D2 scenario into `<dir>`:
//! `d2.pcap`, `wazuh-alerts.json`, `flowlanes.json`, `opencanary.json`.
//! `tw-testgen mirror <dir>`: the R1 scenario: `mirror.pcap`, `flowlanes.json`.

#![forbid(unsafe_code)]

use std::path::PathBuf;
use tw_testgen::mirror::mirror;
use tw_testgen::{flowlanes_events, json_lines, opencanary_events, scenario, wazuh_alerts};

fn main() {
    let mut args = std::env::args().skip(1);
    let dir = match (args.next(), args.next()) {
        (Some(m), Some(d)) if m == "mirror" => {
            let (pcap, sweep) = mirror();
            let d = PathBuf::from(d);
            std::fs::create_dir_all(&d).expect("create output directory");
            std::fs::write(d.join("mirror.pcap"), &pcap.bytes).expect("write the capture");
            let flows = json_lines(&flowlanes_events(&sweep));
            std::fs::write(d.join("flowlanes.json"), flows).expect("write the flows");
            eprintln!("wrote {} packets to {}", pcap.packets, d.display());
            return;
        }
        (Some(d), None) if d != "-h" && d != "--help" => PathBuf::from(d),
        _ => {
            eprintln!("usage: tw-testgen [mirror] <dir>");
            std::process::exit(2);
        }
    };
    let s = scenario();
    let write = |name: &str, bytes: &[u8]| {
        let p = dir.join(name);
        std::fs::write(&p, bytes).unwrap_or_else(|e| {
            eprintln!("cannot write {}: {e}", p.display());
            std::process::exit(1);
        });
    };
    std::fs::create_dir_all(&dir).expect("create output directory");
    write("d2.pcap", &s.pcap.bytes);
    write(
        "wazuh-alerts.json",
        json_lines(&wazuh_alerts(&s.flows)).as_bytes(),
    );
    write(
        "flowlanes.json",
        json_lines(&flowlanes_events(&s.flows)).as_bytes(),
    );
    write(
        "opencanary.json",
        json_lines(&opencanary_events(&s.flows)).as_bytes(),
    );
    eprintln!(
        "wrote {} packets, {} flows to {}",
        s.pcap.packets,
        s.flows.len(),
        dir.display()
    );
}
