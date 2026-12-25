//! What one event says about who asked whom.

use crate::plan::Counts;
use crate::text::{domain, local};
use ipnet::IpNet;
use serde::Deserialize;
use serde_json::Value;
use std::net::IpAddr;
use tw_event::{Event, Source, proto};

/// Which addresses are inside.
#[derive(Clone, Debug, PartialEq)]
pub struct Site {
    pub internal: Vec<IpNet>,
}

/// Which side of a connection a device is on.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Side {
    /// It asked.
    Began,
    /// It was asked.
    Asked,
}

/// Where the other side is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Place {
    Inside,
    Outside,
    /// It may be either.
    Unsure,
    /// No single machine: multicast, broadcast, the machine itself.
    Nobody,
}

/// What shows that a connection took place.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Proof {
    /// TCP: opened, accepted, acknowledged, and then the side that was asked sent
    /// data. Whoever only writes another's address on his packets does not get
    /// that far. Whoever can send both sides past the sensor does.
    Exchanged,
    /// The side that was asked sent something back. The sender may be forged.
    Answered,
    /// Nothing came back, or a refusal.
    Unanswered,
}

/// One connection, or a name that was asked for.
#[derive(Clone, Debug, PartialEq)]
pub struct Contact {
    /// Who asked, and who was asked.
    pub ends: [IpAddr; 2],
    pub proto: u8,
    /// The port that was asked.
    pub port: Option<u16>,
    pub names: Vec<String>,
    /// Whether the sensor saw who began.
    pub direction: bool,
    /// The port it was sent from, if it has the form of an answer that came late: one
    /// UDP packet, nothing back, and a port of a client at the other end.
    pub(crate) late_from: Option<u16>,
    pub proof: Proof,
    /// Bytes of whole packets sent by each side.
    pub bytes: [Option<u64>; 2],
    places: [Place; 2],
}

impl Site {
    /// Where `a` is for a device with the address `own`.
    fn place(&self, a: IpAddr, own: IpAddr) -> Place {
        let broadcast = matches!(a, IpAddr::V4(x) if x.is_broadcast());
        if a.is_unspecified() || a.is_multicast() || a.is_loopback() || broadcast || a == own {
            return Place::Nobody;
        }
        if self.internal.iter().any(|n| n.contains(&a)) {
            return Place::Inside;
        }
        match (a, own) {
            // The provider can give a home other IPv6 addresses on any day.
            (IpAddr::V6(a), IpAddr::V6(o)) if a.segments()[..4] == o.segments()[..4] => {
                Place::Inside
            }
            (IpAddr::V6(a), IpAddr::V6(o)) if a.segments()[..3] == o.segments()[..3] => {
                Place::Unsure
            }
            // Somebody's own network, and not known here: a VPN, say.
            _ if local(a) => Place::Unsure,
            _ => Place::Outside,
        }
    }
}

impl Contact {
    /// Reads the record of a connection, or of a name that was asked for. What is
    /// neither, is counted. Give it the records of one tool only, or each
    /// connection comes twice.
    pub fn read(e: &Event, site: &Site, counts: &mut Counts) -> Option<Contact> {
        let c = Contact::of(e, site);
        match &c {
            Some(_) => counts.contacts += 1,
            None => counts.other_events += 1,
        }
        c
    }

    fn of(e: &Event, site: &Site) -> Option<Contact> {
        let f = e.flow?;
        let r = &e.raw;
        let tcp = f.proto == proto::TCP;
        if !tcp && f.proto != proto::UDP {
            return None;
        }
        let n = |v: &Value| v.as_u64();
        let mut names = vec![];
        let (direction, exchanged, answered, bytes);
        let mut packets = None;
        match (e.source, e.kind.as_str()) {
            (Source::Zeek, "conn") => {
                // Capital letters are the side that asked: S its opening packet, A an
                // acknowledgement, D data; h and d are the other's answer. With ^,
                // Zeek has turned it around because of the ports.
                let h = r["history"].as_str().unwrap_or("");
                direction = h.starts_with(if tcp { 'S' } else { 'D' }) && !h.contains('^');
                exchanged = ['h', 'A', 'd'].iter().all(|c| h.contains(*c));
                answered = h.contains(if tcp { 'h' } else { 'd' });
                bytes = [n(&r["orig_ip_bytes"]), n(&r["resp_ip_bytes"])];
                packets = n(&r["orig_pkts"]);
            }
            (Source::Suricata, "flow") => {
                let flags = |k: &str| {
                    let x = r["tcp"][k].as_str().unwrap_or("");
                    u8::from_str_radix(x, 16).unwrap_or(0)
                };
                let (a, b) = (flags("tcp_flags_ts"), flags("tcp_flags_tc"));
                // If the first packet it saw was the answer, that side has SYN and
                // ACK, and the other one never a SYN.
                let refused = b & 0x04 != 0 && a & 0x10 == 0;
                direction = !tcp || a & 0x02 != 0 && (b == 0 || b & 0x02 != 0 || refused);
                exchanged = a & 0x12 == 0x12 && b & 0x1a == 0x1a;
                bytes = [
                    n(&r["flow"]["bytes_toserver"]),
                    n(&r["flow"]["bytes_toclient"]),
                ];
                packets = n(&r["flow"]["pkts_toserver"]);
                answered = if tcp {
                    b & 0x12 == 0x12
                } else {
                    bytes[1] > Some(0)
                };
            }
            (Source::Zeek, "ssl" | "http" | "dns") | (Source::Suricata, "tls" | "http" | "dns") => {
                // Suricata writes the answer too.
                if matches!(r["dns"]["type"].as_str(), Some("answer" | "response")) {
                    return None;
                }
                names = e.domains.iter().map(|d| domain(d)).collect();
                if names.is_empty() {
                    return None;
                }
                direction = true;
                exchanged = e.source == Source::Zeek && r["established"] == Value::Bool(true);
                // Of a question in the DNS, only Zeek knows.
                answered = e.kind != "dns" || r["rcode"].is_u64();
                bytes = [None; 2];
            }
            _ => return None,
        }
        // An answer that comes late looks like a question, but is one packet and gets no
        // answer. How many there were has to be told.
        let client = match (f.src_port, f.dst_port) {
            // DHCP.
            (Some(67), Some(68)) | (Some(547), Some(546)) => true,
            (_, to) => to.is_some_and(|p| p >= 1024),
        };
        let late = !tcp && !answered && packets == Some(1) && client;
        let ends = [f.src_ip.to_canonical(), f.dst_ip.to_canonical()];
        Some(Contact {
            ends,
            proto: f.proto,
            port: f.dst_port,
            names,
            direction,
            late_from: f.src_port.filter(|_| late),
            proof: match (tcp && exchanged, answered) {
                (true, _) => Proof::Exchanged,
                (false, true) => Proof::Answered,
                (false, false) => Proof::Unanswered,
            },
            bytes,
            places: [site.place(ends[0], ends[1]), site.place(ends[1], ends[0])],
        })
    }

    /// The other side, for the device on this one.
    pub fn peer(&self, device: Side) -> IpAddr {
        self.ends[1 - device as usize]
    }

    /// Where the other side is.
    pub fn place(&self, device: Side) -> Place {
        self.places[1 - device as usize]
    }

    /// The same packet as the answer to a question that was sent to `port`.
    pub(crate) fn as_answer(&self, port: u16) -> Contact {
        let [a, b] = self.ends;
        let [p, q] = self.places;
        Contact {
            ends: [b, a],
            port: Some(port),
            places: [q, p],
            ..self.clone()
        }
    }

    /// What the device on this side sent.
    pub(crate) fn sent(&self, device: Side) -> Option<u64> {
        self.bytes[device as usize]
    }
}

impl Default for Site {
    /// The networks that everybody may use for himself.
    fn default() -> Self {
        let nets = [
            "10.0.0.0/8",
            "172.16.0.0/12",
            "192.168.0.0/16",
            "169.254.0.0/16",
            "fc00::/7",
            "fe80::/10",
        ];
        Site {
            internal: nets.iter().filter_map(|n| n.parse().ok()).collect(),
        }
    }
}
