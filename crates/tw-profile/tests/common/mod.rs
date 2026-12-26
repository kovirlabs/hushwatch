#![allow(dead_code)]
//! Small files, devices and connections for the tests. All addresses are for
//! documentation, and 192.0.2.0/24 and 2001:db8:1::/64 are inside.

use serde_json::json;
use tw_event::Event;
use tw_ingest::{Format, read_line};
use tw_profile::{
    Contact, Counts, Device, Notice, Plan, Problems, Profiles, Role, Settings, Side, Site,
    Strength, Text,
};

pub const DEVICE: &str = "192.0.2.10";
pub const INSIDE: &str = "192.0.2.20";
pub const OUTSIDE: &str = "198.51.100.7";

pub fn site() -> Site {
    Site {
        internal: vec!["192.0.2.0/24".parse().unwrap()],
    }
}

/// One rule. `more` replaces a line that begins with the same word, or is added.
pub fn rule(name: &str, says: &str, when: &str, more: &[&str]) -> String {
    let mut lines = vec![
        format!("name = {name:?}"),
        format!("says = {says:?}"),
        "reason = \"because of its job\"".to_string(),
        "status = \"provisional\"".to_string(),
        "source = { from = \"job\" }".to_string(),
        format!("when = {{ {when} }}"),
    ];
    for m in more {
        let word = m.split('=').next().unwrap().trim();
        lines.retain(|l| l.split('=').next().unwrap().trim() != word);
        if m.contains('=') {
            lines.push(m.to_string());
        }
    }
    format!("[[rule]]\n{}\n", lines.join("\n"))
}

pub fn began(with: &str, ports: &str) -> String {
    format!("side = \"began\", with = \"{with}\", proto = \"tcp\", ports = [{ports}]")
}

pub fn asked(with: &str, ports: &str) -> String {
    began(with, ports).replace("began", "asked")
}

/// A file for a kind (`cam`), a maker (`cam/acme`) or a model (`cam/acme/one`).
pub fn file(what: &str, rules: &[String]) -> Text {
    let p: Vec<&str> = what.split('/').collect();
    let layer = ["kind", "maker", "model"][p.len() - 1];
    let mut text = format!("schema = 1\nlayer = {layer:?}\ntitle = \"x\"\nversion = 1\n");
    for (k, v) in ["kind", "maker", "model"].iter().zip(&p) {
        text += &format!("{k} = {v:?}\n");
    }
    text += &rules.join("\n");
    Text {
        name: format!("{layer}/{}.toml", p.join("-")),
        text,
    }
}

/// Adds the list of all names.
pub fn all(mut files: Vec<Text>, retired: &str) -> Vec<Text> {
    let names: Vec<String> = files
        .iter()
        .flat_map(|f| f.text.lines())
        .filter_map(|l| l.strip_prefix("name = "))
        .map(String::from)
        .collect();
    files.push(Text {
        name: "names.toml".into(),
        text: format!("schema = 1\nused = [{}]\n{retired}", names.join(", ")),
    });
    files
}

pub fn load(files: Vec<Text>, owner: Option<&str>) -> Result<Profiles, Problems> {
    Profiles::load(&all(files, ""), owner, &Settings::default())
}

pub fn owner(body: &str) -> String {
    format!("schema = 1\nlayer = \"owner\"\n{body}")
}

/// `cam`, `cam/acme` or `cam/acme/one`; several for several kinds.
pub fn device(label: &str, roles: &[&str]) -> Device {
    let role = |r: &&str| {
        let mut p = r.split('/').map(String::from);
        Role {
            kind: p.next().unwrap(),
            maker: p.next(),
            model: p.next(),
        }
    };
    Device {
        label: label.into(),
        roles: roles.iter().map(role).collect(),
    }
}

/// A connection as Zeek writes it, with a history.
pub fn zeek(from: &str, to: &str, proto: &str, port: u16, history: &str) -> Event {
    let v = json!({"ts": 1.0, "uid": "C1", "id.orig_h": from, "id.orig_p": 50_000,
        "id.resp_h": to, "id.resp_p": port, "proto": proto, "history": history,
        "orig_ip_bytes": 5_000, "resp_ip_bytes": 4_000});
    read_line(Format::ZeekConn, &v.to_string()).unwrap()
}

/// The same as Suricata writes it.
pub fn suricata(from: &str, to: &str, proto: &str, port: u16, ts: &str, tc: &str) -> Event {
    let answered = tc != "00";
    let v = json!({"timestamp": "2026-12-25T10:00:00.000000+0000", "event_type": "flow",
        "src_ip": from, "src_port": 50_000, "dest_ip": to, "dest_port": port, "proto": proto,
        "flow": {"bytes_toserver": 5_000, "bytes_toclient": if answered { 4_000 } else { 0 },
            "pkts_toserver": 5, "pkts_toclient": if answered { 4 } else { 0 }},
        "tcp": {"tcp_flags_ts": ts, "tcp_flags_tc": tc}});
    read_line(Format::SuricataEve, &v.to_string()).unwrap()
}

pub const WHOLE: &str = "ShADadFf";

/// What a plan says of an event for the device on one side: rules and strength.
pub fn says(plan: &Plan, e: &Event, side: Side) -> Vec<(String, Strength)> {
    let mut n = Counts::default();
    let Some(c) = Contact::read(e, &site(), &mut n) else {
        return vec![];
    };
    let all = plan.look(&c, side, true, &mut n);
    all.iter()
        .map(|n: &Notice| (n.rule.to_string(), n.strength))
        .collect()
}

/// The rules that a whole TCP connection begun by the device breaks.
pub fn broken(plan: &Plan, to: &str, port: u16) -> Vec<String> {
    let e = zeek(DEVICE, to, "tcp", port, WHOLE);
    let all = says(plan, &e, Side::Began);
    all.into_iter().map(|(n, _)| n).collect()
}
