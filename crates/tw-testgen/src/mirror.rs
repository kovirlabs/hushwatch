//! What a mirror port at a gateway shows, small: a device that gets its
//! address, one real sweep, and what gateways and servers do that only looks
//! like one. Traffic between two VLANs passes the port twice, once with each
//! tag, as it does on the port of a router.

use crate::packet::{self, ACK, PSH, Pcap, SYN};
use crate::{GenFlow, T0, flow, payload};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// The device that asks for an address.
pub const LAMP_MAC: [u8; 6] = [0x02, 0, 0, 0, 0, 0x40];
/// Hosts in each of the groups below. A threshold of ten tells them apart.
pub const HOSTS: u8 = 12;
/// The two networks, as a router on a stick would have them.
pub const VLANS: [u16; 2] = [20, 30];
/// The one that sweeps.
pub const SWEEPER: &str = "192.0.2.66";

const RST: u8 = 0x04;
const GATEWAY: [u8; 6] = packet::GATEWAY_MAC;

/// The frame with other hardware addresses and a VLAN tag.
fn tagged(frame: &[u8], from: [u8; 6], to: [u8; 6], vlan: u16) -> Vec<u8> {
    let mut f = [&to[..], &from[..], &0x8100u16.to_be_bytes()].concat();
    f.extend_from_slice(&vlan.to_be_bytes());
    f.extend_from_slice(&frame[12..]);
    f
}

fn v4(net: [u8; 3], host: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(net[0], net[1], net[2], host))
}

/// A DHCP message (RFC 2131): 1 discover, 2 offer, 3 request, 5 ack.
fn dhcp(kind: u8, offered: Ipv4Addr, server: Ipv4Addr) -> Vec<u8> {
    let reply = matches!(kind, 2 | 5);
    let mut m = vec![if reply { 2 } else { 1 }, 1, 6, 0];
    m.extend_from_slice(&0x4857_0001u32.to_be_bytes());
    m.extend_from_slice(&[0; 8]);
    m.extend_from_slice(&if reply { offered.octets() } else { [0; 4] });
    m.extend_from_slice(&[0; 8]);
    m.extend_from_slice(&LAMP_MAC);
    m.resize(236, 0);
    m.extend_from_slice(&[99, 130, 83, 99, 53, 1, kind]);
    if reply {
        m.extend_from_slice(&[54, 4]);
        m.extend_from_slice(&server.octets());
        m.extend_from_slice(&[51, 4]);
        m.extend_from_slice(&3600u32.to_be_bytes());
    } else {
        m.extend_from_slice(&[12, 4]);
        m.extend_from_slice(b"lamp");
    }
    if kind == 3 {
        m.extend_from_slice(&[50, 4]);
        m.extend_from_slice(&offered.octets());
    }
    m.push(255);
    m
}

/// An ICMPv6 neighbour solicitation to one address (RFC 4861).
fn solicitation(from: Ipv6Addr, to: Ipv6Addr) -> Vec<u8> {
    let mut s = vec![135, 0, 0, 0, 0, 0, 0, 0];
    s.extend_from_slice(&to.octets());
    let mut all = [&from.octets()[..], &to.octets()[..]].concat();
    all.extend_from_slice(&[0, 0, 0, s.len() as u8, 0, 0, 0, 58]);
    all.extend_from_slice(&s);
    let c = packet::checksum(&all);
    s[2..4].copy_from_slice(&c.to_be_bytes());
    let mut f = vec![0; 12];
    f.extend_from_slice(&[0x86, 0xdd, 0x60, 0, 0, 0, 0, s.len() as u8, 58, 255]);
    f.extend_from_slice(&from.octets());
    f.extend_from_slice(&to.octets());
    f.extend_from_slice(&s);
    f
}

/// The capture, and the flows of the sweep as the gateway would report them.
pub fn mirror() -> (Pcap, Vec<GenFlow>) {
    let mut p = Pcap::new();
    let mut id = 0x2000;
    let (a, b) = ([192, 0, 2], [198, 51, 100]);
    let at = |ms: i64| T0 + ms * 1000;
    let mac = |host: u8| [0x02, 0, 0, 0, 1, host];
    let mut next = || {
        id += 1;
        id
    };

    // A device gets an address.
    let (lease, server) = (Ipv4Addr::new(192, 0, 2, 40), Ipv4Addr::new(192, 0, 2, 1));
    let all = IpAddr::V4(Ipv4Addr::BROADCAST);
    let none = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
    for (i, kind) in [1, 2, 3, 5].into_iter().enumerate() {
        let m = dhcp(kind, lease, server);
        let t = at(1000 + i as i64 * 10);
        if matches!(kind, 1 | 3) {
            let f = packet::udp(none, all, 68, 67, &m, true, next());
            p.push(t, &tagged(&f, LAMP_MAC, [0xff; 6], VLANS[0]));
        } else {
            let f = packet::udp(server.into(), lease.into(), 67, 68, &m, false, next());
            p.push(t, &tagged(&f, GATEWAY, LAMP_MAC, VLANS[0]));
        }
    }

    // One host tries the same port of many in the other network. Each packet
    // comes by twice.
    let mut sweep = Vec::new();
    let from: IpAddr = v4(a, 66);
    for h in 1..=HOSTS {
        let (to, port) = (v4(b, h), 41000 + u16::from(h));
        let t = at(2000 + i64::from(h) * 100);
        let syn = packet::tcp(from, to, port, 445, 100, 0, SYN, &[], true, next());
        p.push(t, &tagged(&syn, mac(66), GATEWAY, VLANS[0]));
        p.push(t + 50, &tagged(&syn, GATEWAY, mac(h), VLANS[1]));
        let rst = packet::tcp(to, from, 445, port, 0, 101, RST | ACK, &[], false, next());
        p.push(t + 900, &tagged(&rst, mac(h), GATEWAY, VLANS[1]));
        p.push(t + 950, &tagged(&rst, GATEWAY, mac(66), VLANS[0]));
        let mut f = flow("sweep", SWEEPER, &to.to_string(), 6, port, 445, 0);
        (f.start_micros, f.end_micros) = (t, t + 900);
        (f.packets_c2s, f.packets_s2c, f.bytes_c2s, f.bytes_s2c) = (1, 1, 40, 40);
        sweep.push(f);
    }

    // Answers whose beginning nobody saw: the gateway's DNS and a web server.
    let (_, answer) = payload::dns_pair(7, "www.example.com", v4([203, 0, 113], 80));
    // Each client has ports of its own.
    for h in 100..100 + HOSTS {
        let port = 50000 + 2 * u16::from(h);
        let t = at(4000 + i64::from(h));
        let f = packet::udp(v4(a, 1), v4(a, h), 53, port, &answer, false, next());
        p.push(t, &tagged(&f, GATEWAY, mac(h), VLANS[0]));
        let page = payload::http_ok("x");
        let f = packet::tcp(
            v4(a, 2),
            v4(a, h),
            443,
            port + 1,
            9,
            9,
            PSH | ACK,
            &page,
            false,
            next(),
        );
        p.push(t + 500, &tagged(&f, mac(2), mac(h), VLANS[0]));
    }

    // The gateway looks for its IPv6 neighbours.
    let v6 = |h: u8| Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, u16::from(h));
    for h in 100..100 + HOSTS {
        let f = solicitation(v6(1), v6(h));
        p.push(
            at(5000 + i64::from(h)),
            &tagged(&f, GATEWAY, mac(h), VLANS[0]),
        );
    }
    (p, sweep)
}
