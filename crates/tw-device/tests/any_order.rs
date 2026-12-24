//! Ordinary traffic, forged frames, false leases, forged releases and guests in
//! any order. Whatever comes, some things must never be in the record.

mod common;
use common::*;
use serde_json::json;
use tw_device::{Settings, To};
use tw_event::Mac;
use tw_ingest::Format;
use tw_testgen::message::Rng;

const LEASED: &str = "10.20.0.5";
const FIXED: &str = "10.20.0.9";
const SERVER: &str = "10.20.0.1";

struct Net {
    s: Sim,
    r: Rng,
    /// To give every contact a destination of its own.
    n: u64,
    acked: u64,
    spoke: u64,
}

fn router() -> Mac {
    mac(false, 1)
}
fn thief() -> Mac {
    mac(false, 66)
}
/// The two that are attacked: one with a lease and one with a fixed address.
fn victims() -> [(Mac, &'static str, &'static str); 2] {
    [
        (mac(false, 5), LEASED, "camera"),
        (mac(false, 9), FIXED, "server"),
    ]
}

impl Net {
    fn below(&mut self, n: u64) -> u64 {
        self.r.range(0, n - 1)
    }

    fn ack(&mut self, m: Mac, ip: &str, server: &str, lease: u64) {
        let v = json!({"ts": self.s.ts(), "uids": ["C"], "mac": m, "assigned_addr": ip,
            "server_addr": server, "lease_time": lease, "msg_types": ["REQUEST", "ACK"]});
        self.s.say(Format::ZeekDhcp, v);
    }

    /// A connection of `m`, which only `whose` can have made.
    fn frame(&mut self, m: Mac, from: &str, whose: &str) {
        self.n += 1;
        let net = if whose == "thief" { 19 } else { 18 };
        let to = format!("198.{net}.{}.{}", self.n / 250, self.n % 250 + 1);
        self.s.conn((m, from), (router(), &to), 443, 20);
    }

    /// A name asked for, without a hardware address.
    fn name(&mut self, from: &str, whose: &str) {
        self.n += 1;
        let name = format!("n{}.{whose}.example", self.n);
        self.s.tls(from, &name);
    }

    /// What the two do by themselves: the lease is renewed in time, and the
    /// other one says something at least once a day.
    fn ordinary(&mut self) {
        let [(cam, ..), (server, ..)] = victims();
        if self.s.secs - self.acked > 40_000 {
            self.ack(cam, LEASED, SERVER, 86400);
            self.acked = self.s.secs;
        }
        if self.s.secs - self.spoke > 50_000 {
            self.frame(server, FIXED, "server");
            self.spoke = self.s.secs;
        }
        let (m, ip, whose) = victims()[self.below(2) as usize];
        match self.below(3) {
            0 => self.frame(m, ip, whose),
            1 => self.name(ip, whose),
            _ => {}
        }
    }

    /// Frames with the hardware address of a victim, or with its address.
    fn forged_frames(&mut self) {
        let (m, ip, _) = victims()[self.below(2) as usize];
        match self.below(4) {
            0 => self.frame(m, "203.0.113.77", "thief"),
            1 => {
                for i in 0..=self.below(20) {
                    self.frame(m, &format!("10.99.0.{}", i + 1), "thief");
                }
            }
            2 => self.frame(m, victims()[self.n as usize % 2].1, "thief"),
            _ => self.frame(thief(), ip, "thief"),
        }
    }

    fn forged_dhcp(&mut self) {
        let (m, ip, _) = victims()[self.below(2) as usize];
        let server = [SERVER, "10.20.0.66"][self.below(2) as usize];
        let lease = [1, 600, 86400, 86400 * 30][self.below(4) as usize];
        match self.below(4) {
            0 | 1 => self.ack(thief(), ip, server, lease),
            2 => {
                // The same again, or one more.
                let n = self.below(6);
                let ip = if n < 3 {
                    ip.to_string()
                } else {
                    format!("10.20.0.{}", 90 + n)
                };
                self.ack(m, &ip, server, lease);
            }
            _ => {
                for _ in 0..=self.below(5) {
                    let v = json!({"ts": self.s.ts(), "uids": ["C"], "mac": m,
                        "client_addr": ip, "server_addr": SERVER, "msg_types": ["RELEASE"]});
                    self.s.say(Format::ZeekDhcp, v);
                }
            }
        }
    }

    fn guest(&mut self) {
        let made_up = self.below(2) == 0;
        let g = mac(made_up, 0xc0de00 + self.r.range(0, 3) as u32);
        let from = [
            "0.0.0.0",
            "169.254.99.7",
            "203.0.113.99",
            "10.50.0.7",
            "::",
            "fe80::c0de",
            "fd00:50::c0de",
            "2001:db8:50::c0de",
        ][self.below(8) as usize];
        let v6 = from.contains(':');
        let to = if v6 { "2001:db8:1::1" } else { "198.51.100.1" };
        match self.below(6) {
            0 => {
                let ip = ["10.50.0.7", "10.50.0.8"][self.below(2) as usize];
                self.s.dhcp(g, ip, "guest-name");
            }
            1 => {
                let v = json!({"ts": self.s.ts(), "uids": [], "mac": g,
                    "host_name": "guest-name", "requested_addr": "10.50.0.7",
                    "msg_types": ["DISCOVER"]});
                self.s.say(Format::ZeekDhcp, v);
            }
            2 => self.s.tls("10.50.0.7", "guest-name.example"),
            // It is somewhere else than those who ask for it.
            3 => {
                let (m, ip, _) = victims()[1];
                self.s.conn((m, ip), (g, "10.50.0.7"), 80, 20);
            }
            // The router passes on what a guest sends.
            4 if from != "203.0.113.99" => {
                self.s.conn((router(), from), (mac(false, 1), to), 443, 50);
            }
            _ => self.s.conn((g, from), (router(), to), 443, 50),
        }
    }

    /// No contact of a victim is written down for anybody else.
    fn check(&self, seed: u64) {
        let r = self.s.b().register();
        for d in r.devices() {
            let mine = victims().into_iter().find(|v| v.0 == d.mac).map(|v| v.2);
            // A router that is not named has what passes it, as uncertain. Here
            // nothing of the victims does.
            for t in &d.talks {
                let whose = match &t.to {
                    To::Name(n) => n.split('.').nth(1).unwrap_or("").to_string(),
                    To::Address(a) if a.to_string().starts_with("198.18.") => "a victim".into(),
                    _ => continue,
                };
                let ok = match whose.as_str() {
                    "camera" | "server" => mine == Some(&whose),
                    "a victim" => mine.is_some(),
                    _ => true,
                };
                assert!(ok, "seed {seed}: {:?} under {}", t.to, d.mac);
            }
        }
    }

    fn check_files(&self, seed: u64) {
        self.s.work(true);
        for f in std::fs::read_dir(self.s.dir.path().join("devices")).unwrap() {
            let p = f.unwrap().path();
            if !p.is_file() {
                continue;
            }
            let t = std::fs::read_to_string(&p).unwrap() + p.to_str().unwrap();
            for x in [
                "guest-name",
                "c0de",
                "c0:de",
                "169.254",
                "203.0.113.99",
                "10.50.0",
            ] {
                assert!(!t.contains(x), "seed {seed}: {x} in {t}");
            }
        }
    }
}

#[test]
fn nothing_ends_up_with_the_wrong_one() {
    let mut names = 0;
    let mut disputes = 0;
    // More of them once, by hand: SEEDS=1000
    let seeds = std::env::var("SEEDS").map_or(60, |s| s.parse().unwrap());
    for seed in 0..seeds {
        let set = Settings {
            guest_networks: vec!["10.50.0.0/24".parse().unwrap()],
            routers: if seed % 2 == 0 {
                vec![router()]
            } else {
                vec![]
            },
            dhcp_servers: if seed % 3 == 0 {
                vec![SERVER.parse().unwrap()]
            } else {
                vec![]
            },
            destinations: 1000,
            ..Settings::default()
        };
        let mut n = Net {
            s: Sim::new(set),
            r: Rng::new(seed),
            n: 0,
            acked: 0,
            spoke: 0,
        };
        // Both are known before it begins. Of a device nobody has seen yet,
        // nobody can know that an address is its.
        let [(cam, ..), (server, ..)] = victims();
        n.ack(cam, LEASED, SERVER, 86400);
        n.frame(server, FIXED, "server");
        for i in 0..400u32 {
            // Three hundred times all of it, and then a little over 7
            // days without forged frames.
            let frames = i < 300;
            n.ordinary();
            match n.below(5) {
                0 if frames => n.forged_frames(),
                1 => n.forged_dhcp(),
                2 | 3 => n.guest(),
                _ => {}
            }
            n.ordinary();
            if i % 10 == 9 {
                n.check(seed);
            }
            if i % 40 == 0 {
                n.check_files(seed);
                n.s.restart();
            }
            let secs = if frames {
                n.below(4 * 3600)
            } else {
                7 * DAY / 100 + 40
            };
            n.s.wait(secs + 1);
        }
        n.check_files(seed);
        let r = n.s.b().register();
        for (m, ..) in victims() {
            assert!(!r.passes_on(m), "seed {seed}: {m}");
        }
        let all = r.devices().flat_map(|d| &d.talks);
        names += all.filter(|t| matches!(t.to, To::Name(_))).count();
        disputes += r.status()["events_in_dispute"].as_u64().unwrap();
    }
    // It is not right because nothing is written down.
    assert!(names > 100 && disputes > 100, "{names} {disputes}");
}
