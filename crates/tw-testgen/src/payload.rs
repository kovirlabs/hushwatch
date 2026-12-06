//! Application payloads written from the protocol specifications: DNS
//! (RFC 1035, AAAA from RFC 3596), TLS 1.2 ClientHello and ServerHello
//! (RFC 5246 and the extension RFCs), SSH identification string and
//! SSH_MSG_KEXINIT (RFC 4253), HTTP/1.1 (RFC 9112).

use std::net::IpAddr;

fn u16be(v: usize) -> [u8; 2] {
    u16::try_from(v).expect("fits u16").to_be_bytes()
}

fn u24be(v: usize) -> [u8; 3] {
    let v = u32::try_from(v).expect("fits u24");
    assert!(v < 1 << 24);
    [(v >> 16) as u8, (v >> 8) as u8, v as u8]
}

fn dns_name(name: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for label in name.trim_end_matches('.').split('.') {
        out.push(u8::try_from(label.len()).expect("label length"));
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    out
}

/// A DNS query for `name` (A for an IPv4 answer, AAAA for IPv6) and its
/// answer.
pub fn dns_pair(id: u16, name: &str, answer: IpAddr) -> (Vec<u8>, Vec<u8>) {
    let qtype: u16 = if answer.is_ipv4() { 1 } else { 28 };
    let mut q = Vec::new();
    q.extend_from_slice(&id.to_be_bytes());
    q.extend_from_slice(&0x0100u16.to_be_bytes()); // RD
    q.extend_from_slice(&[0, 1, 0, 0, 0, 0, 0, 0]); // QD=1
    q.extend_from_slice(&dns_name(name));
    q.extend_from_slice(&qtype.to_be_bytes());
    q.extend_from_slice(&1u16.to_be_bytes()); // IN

    let mut r = Vec::new();
    r.extend_from_slice(&id.to_be_bytes());
    r.extend_from_slice(&0x8180u16.to_be_bytes()); // QR RD RA, NOERROR
    r.extend_from_slice(&[0, 1, 0, 1, 0, 0, 0, 0]); // QD=1 AN=1
    r.extend_from_slice(&dns_name(name));
    r.extend_from_slice(&qtype.to_be_bytes());
    r.extend_from_slice(&1u16.to_be_bytes());
    r.extend_from_slice(&0xc00cu16.to_be_bytes()); // pointer to the question name
    r.extend_from_slice(&qtype.to_be_bytes());
    r.extend_from_slice(&1u16.to_be_bytes());
    r.extend_from_slice(&300u32.to_be_bytes()); // TTL
    match answer {
        IpAddr::V4(a) => {
            r.extend_from_slice(&4u16.to_be_bytes());
            r.extend_from_slice(&a.octets());
        }
        IpAddr::V6(a) => {
            r.extend_from_slice(&16u16.to_be_bytes());
            r.extend_from_slice(&a.octets());
        }
    }
    (q, r)
}

fn ext(out: &mut Vec<u8>, kind: u16, body: &[u8]) {
    out.extend_from_slice(&kind.to_be_bytes());
    out.extend_from_slice(&u16be(body.len()));
    out.extend_from_slice(body);
}

fn handshake_record(msg_type: u8, body: &[u8], record_version: u16) -> Vec<u8> {
    let mut hs = vec![msg_type];
    hs.extend_from_slice(&u24be(body.len()));
    hs.extend_from_slice(body);
    let mut rec = vec![0x16];
    rec.extend_from_slice(&record_version.to_be_bytes());
    rec.extend_from_slice(&u16be(hs.len()));
    rec.extend_from_slice(&hs);
    rec
}

fn filled(seed: u8, n: usize) -> Vec<u8> {
    (0..n)
        .map(|i| seed.wrapping_mul(31).wrapping_add(i as u8))
        .collect()
}

/// A TLS ClientHello offering TLS 1.3 and 1.2, with SNI `sni` and ALPN
/// `h2`, `http/1.1`.
pub fn tls_client_hello(sni: &str) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(&0x0303u16.to_be_bytes());
    b.extend_from_slice(&filled(7, 32)); // random
    b.push(32);
    b.extend_from_slice(&filled(9, 32)); // session id
    let suites: [u16; 13] = [
        0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0x009c, 0x009d,
        0x002f, 0x0035,
    ];
    b.extend_from_slice(&u16be(suites.len() * 2));
    for s in suites {
        b.extend_from_slice(&s.to_be_bytes());
    }
    b.extend_from_slice(&[1, 0]); // compression: null

    let mut exts = Vec::new();
    let mut sn = vec![0u8]; // host_name
    sn.extend_from_slice(&u16be(sni.len()));
    sn.extend_from_slice(sni.as_bytes());
    let mut sn_list = u16be(sn.len()).to_vec();
    sn_list.extend_from_slice(&sn);
    ext(&mut exts, 0x0000, &sn_list); // server_name
    ext(&mut exts, 0x0017, &[]); // extended_master_secret
    ext(&mut exts, 0xff01, &[0]); // renegotiation_info
    ext(
        &mut exts,
        0x000a,
        &[0, 6, 0x00, 0x1d, 0x00, 0x17, 0x00, 0x18],
    ); // supported_groups
    ext(&mut exts, 0x000b, &[1, 0]); // ec_point_formats
    ext(&mut exts, 0x0023, &[]); // session_ticket
    let alpn: &[u8] = &[
        2, b'h', b'2', 8, b'h', b't', b't', b'p', b'/', b'1', b'.', b'1',
    ];
    let mut alpn_list = u16be(alpn.len()).to_vec();
    alpn_list.extend_from_slice(alpn);
    ext(&mut exts, 0x0010, &alpn_list); // ALPN
    let sigs: [u16; 8] = [
        0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601,
    ];
    let mut sig = u16be(sigs.len() * 2).to_vec();
    for s in sigs {
        sig.extend_from_slice(&s.to_be_bytes());
    }
    ext(&mut exts, 0x000d, &sig); // signature_algorithms
    ext(&mut exts, 0x002b, &[4, 0x03, 0x04, 0x03, 0x03]); // supported_versions
    b.extend_from_slice(&u16be(exts.len()));
    b.extend_from_slice(&exts);
    handshake_record(1, &b, 0x0301)
}

/// A TLS 1.2 ServerHello choosing ECDHE-RSA-AES128-GCM-SHA256 and
/// `http/1.1`, followed by ServerHelloDone.
pub fn tls_server_hello() -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(&0x0303u16.to_be_bytes());
    b.extend_from_slice(&filled(11, 32));
    b.push(32);
    b.extend_from_slice(&filled(9, 32)); // echoes the client's session id
    b.extend_from_slice(&0xc02fu16.to_be_bytes());
    b.push(0);
    let mut exts = Vec::new();
    ext(&mut exts, 0xff01, &[0]);
    ext(&mut exts, 0x000b, &[1, 0]);
    ext(&mut exts, 0x0017, &[]);
    let alpn: &[u8] = &[8, b'h', b't', b't', b'p', b'/', b'1', b'.', b'1'];
    let mut alpn_list = u16be(alpn.len()).to_vec();
    alpn_list.extend_from_slice(alpn);
    ext(&mut exts, 0x0010, &alpn_list);
    b.extend_from_slice(&u16be(exts.len()));
    b.extend_from_slice(&exts);
    let mut out = handshake_record(2, &b, 0x0303);
    out.extend_from_slice(&handshake_record(14, &[], 0x0303)); // ServerHelloDone
    out
}

/// SSH identification string (RFC 4253 section 4.2).
pub fn ssh_banner(software: &str) -> Vec<u8> {
    format!("SSH-2.0-{software}\r\n").into_bytes()
}

/// SSH_MSG_KEXINIT in an unencrypted binary packet (RFC 4253 sections 6
/// and 7.1). `lists` are the ten name-lists in protocol order.
pub fn ssh_kexinit(cookie_seed: u8, lists: [&str; 10]) -> Vec<u8> {
    let mut payload = vec![20u8]; // SSH_MSG_KEXINIT
    payload.extend_from_slice(&filled(cookie_seed, 16));
    for l in lists {
        payload.extend_from_slice(&u32::try_from(l.len()).expect("len").to_be_bytes());
        payload.extend_from_slice(l.as_bytes());
    }
    payload.push(0); // first_kex_packet_follows
    payload.extend_from_slice(&0u32.to_be_bytes()); // reserved
    // packet_length(4) + padding_length(1) + payload + padding is a
    // multiple of 8, with at least 4 bytes of padding.
    let mut pad = 8 - (5 + payload.len()) % 8;
    if pad < 4 {
        pad += 8;
    }
    let packet_length = 1 + payload.len() + pad;
    let mut out = u32::try_from(packet_length)
        .expect("len")
        .to_be_bytes()
        .to_vec();
    out.push(u8::try_from(pad).expect("pad"));
    out.extend_from_slice(&payload);
    out.extend(std::iter::repeat_n(0u8, pad));
    out
}

pub fn http_get(host: &str, path: &str) -> Vec<u8> {
    format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: hushwatch-testgen/0.1\r\nAccept: */*\r\n\r\n"
    )
    .into_bytes()
}

pub fn http_ok(body: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kexinit_is_block_aligned() {
        let k = ssh_kexinit(1, ["a", "b", "c", "d", "e", "f", "g", "h", "", ""]);
        assert_eq!(k.len() % 8, 0);
        let len = u32::from_be_bytes([k[0], k[1], k[2], k[3]]) as usize;
        assert_eq!(len + 4, k.len());
        assert!(k[4] >= 4);
    }

    #[test]
    fn tls_record_lengths_are_consistent() {
        let ch = tls_client_hello("secure.example.com");
        assert_eq!(ch[0], 0x16);
        let rec_len = usize::from(u16::from_be_bytes([ch[3], ch[4]]));
        assert_eq!(rec_len + 5, ch.len());
        let hs_len = (usize::from(ch[6]) << 16) | (usize::from(ch[7]) << 8) | usize::from(ch[8]);
        assert_eq!(hs_len + 4, rec_len);
    }

    #[test]
    fn dns_answer_points_at_question() {
        let (q, r) = dns_pair(7, "www.example.com", "203.0.113.80".parse().unwrap());
        assert_eq!(&q[..2], &[0, 7]);
        assert_eq!(&r[q.len()..q.len() + 2], &[0xc0, 0x0c]);
    }
}
