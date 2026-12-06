//! Ethernet, IPv4, IPv6, TCP, UDP and ICMP frames with correct checksums,
//! and a classic pcap writer (link type 1, Ethernet; microsecond times).

use std::net::IpAddr;

pub const CLIENT_MAC: [u8; 6] = [0x02, 0, 0, 0, 0, 0x0a];
pub const GATEWAY_MAC: [u8; 6] = [0x02, 0, 0, 0, 0, 0x01];

/// A classic pcap file in memory.
pub struct Pcap {
    pub bytes: Vec<u8>,
    pub packets: usize,
}

impl Default for Pcap {
    fn default() -> Self {
        Self::new()
    }
}

impl Pcap {
    pub fn new() -> Pcap {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&0xa1b2_c3d4u32.to_le_bytes()); // magic, microseconds
        bytes.extend_from_slice(&2u16.to_le_bytes()); // version 2.4
        bytes.extend_from_slice(&4u16.to_le_bytes());
        bytes.extend_from_slice(&0i32.to_le_bytes()); // thiszone
        bytes.extend_from_slice(&0u32.to_le_bytes()); // sigfigs
        bytes.extend_from_slice(&65_535u32.to_le_bytes()); // snaplen
        bytes.extend_from_slice(&1u32.to_le_bytes()); // LINKTYPE_ETHERNET
        Pcap { bytes, packets: 0 }
    }

    pub fn push(&mut self, ts_micros: i64, frame: &[u8]) {
        let secs = u32::try_from(ts_micros.div_euclid(1_000_000)).expect("time after 1970");
        let us = u32::try_from(ts_micros.rem_euclid(1_000_000)).expect("in range");
        let len = u32::try_from(frame.len()).expect("frame size");
        self.bytes.extend_from_slice(&secs.to_le_bytes());
        self.bytes.extend_from_slice(&us.to_le_bytes());
        self.bytes.extend_from_slice(&len.to_le_bytes());
        self.bytes.extend_from_slice(&len.to_le_bytes());
        self.bytes.extend_from_slice(frame);
        self.packets += 1;
    }
}

fn sum16(data: &[u8], mut acc: u32) -> u32 {
    let mut chunks = data.chunks_exact(2);
    for c in &mut chunks {
        acc += u32::from(u16::from_be_bytes([c[0], c[1]]));
    }
    if let [last] = chunks.remainder() {
        acc += u32::from(*last) << 8;
    }
    acc
}

fn fold(mut acc: u32) -> u16 {
    while acc > 0xffff {
        acc = (acc & 0xffff) + (acc >> 16);
    }
    !(acc as u16)
}

/// Internet checksum (RFC 1071).
pub fn checksum(data: &[u8]) -> u16 {
    fold(sum16(data, 0))
}

fn pseudo_header_sum(src: IpAddr, dst: IpAddr, proto: u8, len: usize) -> u32 {
    let mut ph = Vec::new();
    match (src, dst) {
        (IpAddr::V4(s), IpAddr::V4(d)) => {
            ph.extend_from_slice(&s.octets());
            ph.extend_from_slice(&d.octets());
            ph.push(0);
            ph.push(proto);
            ph.extend_from_slice(&u16::try_from(len).expect("len").to_be_bytes());
        }
        (IpAddr::V6(s), IpAddr::V6(d)) => {
            ph.extend_from_slice(&s.octets());
            ph.extend_from_slice(&d.octets());
            ph.extend_from_slice(&u32::try_from(len).expect("len").to_be_bytes());
            ph.extend_from_slice(&[0, 0, 0, proto]);
        }
        _ => panic!("mixed address families"),
    }
    sum16(&ph, 0)
}

/// Wraps a transport segment (checksum already set) in IP and Ethernet.
fn ip_frame(
    src: IpAddr,
    dst: IpAddr,
    proto: u8,
    segment: &[u8],
    from_client: bool,
    ip_id: u16,
) -> Vec<u8> {
    let (smac, dmac) = if from_client {
        (CLIENT_MAC, GATEWAY_MAC)
    } else {
        (GATEWAY_MAC, CLIENT_MAC)
    };
    let mut f = Vec::with_capacity(14 + 40 + segment.len());
    f.extend_from_slice(&dmac);
    f.extend_from_slice(&smac);
    match (src, dst) {
        (IpAddr::V4(s), IpAddr::V4(d)) => {
            f.extend_from_slice(&0x0800u16.to_be_bytes());
            let total = u16::try_from(20 + segment.len()).expect("len");
            let mut h = vec![0x45, 0];
            h.extend_from_slice(&total.to_be_bytes());
            h.extend_from_slice(&ip_id.to_be_bytes());
            h.extend_from_slice(&0x4000u16.to_be_bytes()); // don't fragment
            h.push(if from_client { 128 } else { 56 }); // TTL
            h.push(proto);
            h.extend_from_slice(&[0, 0]);
            h.extend_from_slice(&s.octets());
            h.extend_from_slice(&d.octets());
            let c = checksum(&h);
            h[10..12].copy_from_slice(&c.to_be_bytes());
            f.extend_from_slice(&h);
        }
        (IpAddr::V6(s), IpAddr::V6(d)) => {
            f.extend_from_slice(&0x86ddu16.to_be_bytes());
            f.extend_from_slice(&[0x60, 0, 0, 0]);
            f.extend_from_slice(&u16::try_from(segment.len()).expect("len").to_be_bytes());
            f.push(proto);
            f.push(64); // hop limit
            f.extend_from_slice(&s.octets());
            f.extend_from_slice(&d.octets());
        }
        _ => panic!("mixed address families"),
    }
    f.extend_from_slice(segment);
    f
}

pub const FIN: u8 = 0x01;
pub const SYN: u8 = 0x02;
pub const PSH: u8 = 0x08;
pub const ACK: u8 = 0x10;

#[allow(clippy::too_many_arguments)]
pub fn tcp(
    src: IpAddr,
    dst: IpAddr,
    sport: u16,
    dport: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    payload: &[u8],
    from_client: bool,
    ip_id: u16,
) -> Vec<u8> {
    let mut s = Vec::with_capacity(20 + payload.len());
    s.extend_from_slice(&sport.to_be_bytes());
    s.extend_from_slice(&dport.to_be_bytes());
    s.extend_from_slice(&seq.to_be_bytes());
    s.extend_from_slice(&ack.to_be_bytes());
    s.push(5 << 4); // data offset, no options
    s.push(flags);
    s.extend_from_slice(&64_240u16.to_be_bytes()); // window
    s.extend_from_slice(&[0, 0, 0, 0]); // checksum, urgent pointer
    s.extend_from_slice(payload);
    let c = fold(sum16(&s, pseudo_header_sum(src, dst, 6, s.len())));
    s[16..18].copy_from_slice(&c.to_be_bytes());
    ip_frame(src, dst, 6, &s, from_client, ip_id)
}

pub fn udp(
    src: IpAddr,
    dst: IpAddr,
    sport: u16,
    dport: u16,
    payload: &[u8],
    from_client: bool,
    ip_id: u16,
) -> Vec<u8> {
    let len = u16::try_from(8 + payload.len()).expect("len");
    let mut s = Vec::with_capacity(8 + payload.len());
    s.extend_from_slice(&sport.to_be_bytes());
    s.extend_from_slice(&dport.to_be_bytes());
    s.extend_from_slice(&len.to_be_bytes());
    s.extend_from_slice(&[0, 0]);
    s.extend_from_slice(payload);
    let mut c = fold(sum16(&s, pseudo_header_sum(src, dst, 17, s.len())));
    if c == 0 {
        c = 0xffff;
    }
    s[6..8].copy_from_slice(&c.to_be_bytes());
    ip_frame(src, dst, 17, &s, from_client, ip_id)
}

/// ICMPv4 echo request (type 8) or reply (type 0).
pub fn icmp4_echo(
    src: IpAddr,
    dst: IpAddr,
    icmp_type: u8,
    ident: u16,
    seq: u16,
    from_client: bool,
    ip_id: u16,
) -> Vec<u8> {
    let mut s = vec![icmp_type, 0, 0, 0];
    s.extend_from_slice(&ident.to_be_bytes());
    s.extend_from_slice(&seq.to_be_bytes());
    s.extend((0u8..32).map(|i| b'a' + (i % 23)));
    let c = checksum(&s);
    s[2..4].copy_from_slice(&c.to_be_bytes());
    ip_frame(src, dst, 1, &s, from_client, ip_id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc1071_example() {
        // RFC 1071 section 3 example bytes: sum 0xddf2, checksum !0xddf2.
        let data = [0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7];
        assert_eq!(checksum(&data), !0xddf2);
    }

    #[test]
    fn ipv4_header_checksum_verifies_to_zero() {
        let f = udp(
            "192.0.2.10".parse().unwrap(),
            "198.51.100.53".parse().unwrap(),
            5353,
            53,
            b"x",
            true,
            1,
        );
        assert_eq!(checksum(&f[14..34]), 0);
        // UDP checksum over pseudo header + segment verifies to zero too.
        let seg = &f[34..];
        let acc = pseudo_header_sum(
            "192.0.2.10".parse().unwrap(),
            "198.51.100.53".parse().unwrap(),
            17,
            seg.len(),
        );
        assert_eq!(fold(sum16(seg, acc)), 0);
    }
}
