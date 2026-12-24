//! Memory, files and time of a record in which everything is full.
//!
//! ```text
//! cargo run --release -p tw-device --example limits -- MACHINE > runs/...json
//! ```
//!
//! Every device has all the names, addresses, VLANs, services and destinations
//! there is room for, with names as long as they can be. All of it is
//! generated. Linux only: memory is read from `/proc/self/status`.

use serde_json::{Value, json};
use std::path::Path;
use std::process::Command;
use std::time::Instant;
use tw_device::{Book, Settings};
use tw_event::Mac;
use tw_ingest::{Format, read_line};

const WALL: i64 = 1_796_083_200_000_000;
/// As many inputs as the prototype has, with names as long.
const INPUTS: usize = 13;

fn mac(made_up: bool, n: usize) -> Mac {
    let [.., a, b, c] = (n as u32).to_be_bytes();
    Mac([if made_up { 2 } else { 0 }, 0, 0x5e, a, b, c])
}

fn resident_kib() -> u64 {
    let s = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    let line = s.lines().find_map(|l| l.strip_prefix("VmRSS:"));
    let n = line.and_then(|l| l.split_whitespace().next()?.parse().ok());
    n.unwrap_or(0)
}

fn says(program: &str, args: &[&str]) -> String {
    let out = Command::new(program).args(args).output();
    out.map_or(String::new(), |o| {
        String::from_utf8_lossy(&o.stdout).trim().to_string()
    })
}

struct Feed {
    book: Book,
    line: u64,
}

impl Feed {
    fn say(&mut self, f: Format, v: &Value) {
        self.line += 1;
        let e = read_line(f, &v.to_string()).expect("a line that can be read");
        let input = format!(
            "/sensor/generated-input-{:02}.log",
            self.line as usize % INPUTS
        );
        self.book.see((&input, self.line), &e, WALL, Instant::now());
    }
}

fn dhcp(m: Mac, ip: &str, name: &str) -> Value {
    json!({"ts": WALL as f64 / 1e6, "uids": ["C"], "mac": m, "host_name": name,
        "assigned_addr": ip, "requested_addr": ip, "server_addr": "10.0.0.1",
        "lease_time": 86400.0, "msg_types": ["DISCOVER", "OFFER", "REQUEST", "ACK"]})
}

fn conn(a: (Mac, &str), b: (Mac, &str), port: usize, vlan: usize) -> Value {
    json!({"ts": WALL as f64 / 1e6, "uid": "C", "id.orig_h": a.1, "id.orig_p": 50000,
        "id.resp_h": b.1, "id.resp_p": port, "proto": "tcp", "history": "ShADadFf",
        "orig_pkts": 5, "resp_pkts": 5, "vlan": vlan, "orig_l2_addr": a.0, "resp_l2_addr": b.0})
}

fn fill(dir: &Path, set: &Settings) -> Value {
    let inside = vec!["10.0.0.0/8".parse().expect("a network")];
    let before = resident_kib();
    let book = Book::open(dir, set.clone(), inside, Instant::now()).expect("a new folder");
    let mut f = Feed { book, line: 0 };
    let all: Vec<Mac> = (0..set.devices)
        .map(|i| mac(false, i + 10))
        .chain((0..set.made_up).map(|i| mac(true, i + 10)))
        .collect();
    let of = |i: usize, k: usize| format!("10.{k}.{}.{}", i / 250, i % 250 + 1);
    let router = mac(false, 9);
    for (i, m) in all.iter().enumerate() {
        for k in 1..=16 {
            let name = format!("{:0>62}{}", i, k % 8 + 10);
            f.say(Format::ZeekDhcp, &dhcp(*m, &of(i, k), &name));
            let v6 = format!("2001:db8::{i:x}:{k:x}");
            f.say(
                Format::ZeekConn,
                &conn((*m, &v6), (router, "2001:db8:1::1"), 443, k),
            );
        }
    }
    for (i, m) in all.iter().enumerate() {
        let ip = of(i, 16);
        for k in 0..set.destinations.max(64) {
            let j = (i + k + 1) % all.len();
            f.say(
                Format::ZeekConn,
                &conn((*m, &ip), (all[j], &of(j, 16)), k % 64 + 1, k % 8 + 1),
            );
            let out = format!("198.51.{}.{}", k / 250, k % 250 + 1);
            f.say(Format::ZeekConn, &conn((*m, &ip), (router, &out), 443, 1));
            let name = format!("{k:0>63}.{:0>28}.example", 0);
            f.say(Format::ZeekSsl, &json!({"ts": WALL as f64 / 1e6, "uid": "C", "id.orig_h": ip,
                "id.orig_p": 50000, "id.resp_h": "203.0.113.1", "id.resp_p": 443, "server_name": name}));
        }
    }
    let lines = f.line;
    let after = resident_kib();
    // Ordinary connections of known devices, read before so that only the
    // register is measured.
    let events: Vec<_> = (0..100_000)
        .map(|n| {
            let (i, k) = (n % all.len(), n / all.len() % set.destinations);
            let out = format!("198.51.{}.{}", k / 250, k % 250 + 1);
            let v = conn((all[i], &of(i, 16)), (router, &out), 443, 1);
            read_line(Format::ZeekConn, &v.to_string()).expect("a line that can be read")
        })
        .collect();
    let t = Instant::now();
    for (n, e) in events.iter().enumerate() {
        f.book.see(
            ("/sensor/generated-input-00.log", lines + n as u64 + 1),
            e,
            WALL,
            Instant::now(),
        );
    }
    let each = t.elapsed().as_nanos() as f64 / events.len() as f64;
    let now = Instant::now();
    f.book.work(now, WALL, now, true);
    let took = now.elapsed().as_millis() as u64;
    // What the engine hands over for the page.
    let t = Instant::now();
    let copy = f.book.snapshot().expect("all is written");
    let locked = t.elapsed().as_micros() as u64;
    let v = copy.view(WALL);
    let mut page: Vec<usize> = v.devices.iter().map(|d| d.to_string().len() + 1).collect();
    page.push(v.head.to_string().len() + 1);
    let view = t.elapsed().as_millis() as u64;
    let left_out = v.devices.iter().filter(|d| d["left_out"] == true).count();
    drop(copy);
    let r = f.book.register();
    let full = r.devices().filter(|d| {
        (
            d.names.len(),
            d.addresses.len(),
            d.vlans.len(),
            d.services.len(),
            d.talks.len(),
        ) == (8, 32, 8, 64, 3 * set.destinations)
    });
    json!({
        "lines": lines,
        "devices": r.devices().count(),
        "devices_that_are_full": full.count(),
        "resident_kib_before": before,
        "resident_kib_after": after,
        "nanoseconds_for_an_event": each.round(),
        "milliseconds_to_write_everything": took,
        "for_the_page": {
            "bytes": page.iter().sum::<usize>(),
            "bytes_of_the_list": page.last(),
            "microseconds_the_record_is_locked": locked,
            "milliseconds": view,
            "devices_without_destinations": left_out,
        },
    })
}

fn load(dir: &Path, set: &Settings) -> Value {
    let before = resident_kib();
    let t = Instant::now();
    let b = Book::open(dir, set.clone(), vec![], t).expect("the folder");
    json!({
        "milliseconds": t.elapsed().as_millis() as u64,
        "devices": b.register().devices().count(),
        "resident_kib_before": before,
        "resident_kib_after": resident_kib(),
    })
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let set = Settings::default();
    if let [what, dir] = &args[..]
        && what == "load"
    {
        println!("{}", load(Path::new(dir), &set));
        return;
    }
    let machine = args.first().cloned().unwrap_or("unnamed".into());
    let dir = tempfile::tempdir().expect("a folder");
    let filled = fill(dir.path(), &set);
    let (mut bytes, mut largest, mut files) = (0, 0, 0);
    for f in std::fs::read_dir(dir.path().join("devices")).expect("the folder") {
        let m = f.and_then(|f| f.metadata()).expect("a file");
        if m.is_file() {
            (bytes, largest, files) = (bytes + m.len(), largest.max(m.len()), files + 1);
        }
    }
    let me = std::env::current_exe().expect("this program");
    let again = says(
        &me.display().to_string(),
        &["load", &dir.path().display().to_string()],
    );
    let run = json!({
        "what": "the record of devices with every place taken and every device full",
        "machine": machine,
        "os": says("uname", &["-srm"]),
        "rust": says("rustc", &["--version"]),
        "command": "cargo run --release -p tw-device --example limits -- MACHINE",
        "settings": {"devices": set.devices, "made_up": set.made_up, "destinations": set.destinations},
        "filled": filled,
        "files": {"number": files, "bytes": bytes, "largest": largest},
        "read_again_by_a_new_process": serde_json::from_str::<Value>(&again).unwrap_or_default(),
    });
    println!("{run:#}");
}
