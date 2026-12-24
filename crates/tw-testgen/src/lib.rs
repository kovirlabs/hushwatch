//! Generated test traffic for the D2 gate.
//!
//! [`scenario`] builds one small pcap of seven flows (DNS over IPv4 and
//! IPv6, HTTP, TLS, SSH, ICMP echo, and an HTTP request to a canary) and
//! describes each flow, so that matching Wazuh (Sysmon network
//! connection), flowlanes and OpenCanary events can be generated for the
//! same flows. Everything is deterministic: the same build writes the same
//! bytes.
//!
//! Addresses are documentation ranges only (RFC 5737 `192.0.2.0/24`,
//! `198.51.100.0/24`, `203.0.113.0/24`; RFC 3849 `2001:db8::/32`), names
//! are under `example.com`/`.net`/`.org` (RFC 2606), MACs are locally
//! administered. No real network data.
//!
//! [`message`] generates single log messages of many kinds for the
//! message-template tests (step T1).

#![forbid(unsafe_code)]

pub mod message;
pub mod mirror;
pub mod packet;
pub mod payload;

use packet::{ACK, FIN, PSH, Pcap, SYN};
use serde_json::{Value, json};
use std::net::IpAddr;

/// 2026-12-01T10:00:00Z in microseconds.
pub const T0: i64 = 1_796_119_200_000_000;

/// The Windows host that the generated Wazuh events come from.
pub const WIN_HOST: &str = "ws-test-01";
pub const WIN_USER: &str = "TESTLAB\\alice";
pub const CANARY_NODE: &str = "canary-test-01";

/// One generated flow, as the originator saw it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GenFlow {
    pub name: &'static str,
    pub src: IpAddr,
    pub dst: IpAddr,
    pub proto: u8,
    /// Ports for TCP and UDP; ICMP type and code for ICMP.
    pub sport: u16,
    pub dport: u16,
    pub start_micros: i64,
    pub end_micros: i64,
    pub packets_c2s: u64,
    pub packets_s2c: u64,
    pub bytes_c2s: u64,
    pub bytes_s2c: u64,
    /// Process that opened it on the Windows host, for TCP flows the
    /// Wazuh events describe.
    pub image: Option<&'static str>,
    /// Domain the client asked for, if any.
    pub domain: Option<&'static str>,
}

pub struct Scenario {
    pub pcap: Pcap,
    pub flows: Vec<GenFlow>,
}

fn ip(s: &str) -> IpAddr {
    s.parse().expect("literal address")
}

struct Builder {
    pcap: Pcap,
    ip_id: u16,
}

impl Builder {
    fn next_id(&mut self) -> u16 {
        self.ip_id = self.ip_id.wrapping_add(1);
        self.ip_id
    }

    fn add(&mut self, t: i64, frame: &[u8], f: &mut GenFlow, from_client: bool) {
        self.pcap.push(t, frame);
        let n = frame.len() as u64;
        if from_client {
            f.packets_c2s += 1;
            f.bytes_c2s += n;
        } else {
            f.packets_s2c += 1;
            f.bytes_s2c += n;
        }
        f.end_micros = t;
    }

    /// A full TCP session: handshake, the exchanges in order (each data
    /// segment acknowledged), then FIN from the client.
    fn tcp_session(&mut self, mut f: GenFlow, exchanges: &[(bool, Vec<u8>)]) -> GenFlow {
        let (c, s, cp, sp) = (f.src, f.dst, f.sport, f.dport);
        let mut t = f.start_micros;
        let mut cseq: u32 = 1_000_000 + u32::from(cp);
        let mut sseq: u32 = 5_000_000 + u32::from(sp);
        let step = 1_000;

        let id = self.next_id();
        let fr = packet::tcp(c, s, cp, sp, cseq, 0, SYN, &[], true, id);
        self.add(t, &fr, &mut f, true);
        cseq += 1;
        t += step;
        let id = self.next_id();
        let fr = packet::tcp(s, c, sp, cp, sseq, cseq, SYN | ACK, &[], false, id);
        self.add(t, &fr, &mut f, false);
        sseq += 1;
        t += step;
        let id = self.next_id();
        let fr = packet::tcp(c, s, cp, sp, cseq, sseq, ACK, &[], true, id);
        self.add(t, &fr, &mut f, true);

        for (from_client, data) in exchanges {
            let len = u32::try_from(data.len()).expect("segment size");
            t += step;
            let id = self.next_id();
            if *from_client {
                let fr = packet::tcp(c, s, cp, sp, cseq, sseq, PSH | ACK, data, true, id);
                self.add(t, &fr, &mut f, true);
                cseq += len;
                t += step;
                let id = self.next_id();
                let fr = packet::tcp(s, c, sp, cp, sseq, cseq, ACK, &[], false, id);
                self.add(t, &fr, &mut f, false);
            } else {
                let fr = packet::tcp(s, c, sp, cp, sseq, cseq, PSH | ACK, data, false, id);
                self.add(t, &fr, &mut f, false);
                sseq += len;
                t += step;
                let id = self.next_id();
                let fr = packet::tcp(c, s, cp, sp, cseq, sseq, ACK, &[], true, id);
                self.add(t, &fr, &mut f, true);
            }
        }

        t += step;
        let id = self.next_id();
        let fr = packet::tcp(c, s, cp, sp, cseq, sseq, FIN | ACK, &[], true, id);
        self.add(t, &fr, &mut f, true);
        cseq += 1;
        t += step;
        let id = self.next_id();
        let fr = packet::tcp(s, c, sp, cp, sseq, cseq, FIN | ACK, &[], false, id);
        self.add(t, &fr, &mut f, false);
        sseq += 1;
        t += step;
        let id = self.next_id();
        let fr = packet::tcp(c, s, cp, sp, cseq, sseq, ACK, &[], true, id);
        self.add(t, &fr, &mut f, true);
        f
    }

    fn udp_exchange(&mut self, mut f: GenFlow, request: &[u8], response: &[u8]) -> GenFlow {
        let id = self.next_id();
        let fr = packet::udp(f.src, f.dst, f.sport, f.dport, request, true, id);
        self.add(f.start_micros, &fr, &mut f, true);
        let id = self.next_id();
        let fr = packet::udp(f.dst, f.src, f.dport, f.sport, response, false, id);
        self.add(f.start_micros + 2_000, &fr, &mut f, false);
        f
    }

    fn icmp_echo(&mut self, mut f: GenFlow) -> GenFlow {
        let id = self.next_id();
        let fr = packet::icmp4_echo(f.src, f.dst, 8, 0x4857, 1, true, id);
        self.add(f.start_micros, &fr, &mut f, true);
        let id = self.next_id();
        let fr = packet::icmp4_echo(f.dst, f.src, 0, 0x4857, 1, false, id);
        self.add(f.start_micros + 3_000, &fr, &mut f, false);
        f
    }
}

fn flow(
    name: &'static str,
    src: &str,
    dst: &str,
    proto: u8,
    sport: u16,
    dport: u16,
    second: i64,
) -> GenFlow {
    let start = T0 + second * 1_000_000;
    GenFlow {
        name,
        src: ip(src),
        dst: ip(dst),
        proto,
        sport,
        dport,
        start_micros: start,
        end_micros: start,
        packets_c2s: 0,
        packets_s2c: 0,
        bytes_c2s: 0,
        bytes_s2c: 0,
        image: None,
        domain: None,
    }
}

const BROWSER: &str = "C:\\Program Files\\TestBrowser\\browser.exe";
const SSH_EXE: &str = "C:\\Windows\\System32\\OpenSSH\\ssh.exe";

/// The D2 scenario.
pub fn scenario() -> Scenario {
    let mut b = Builder {
        pcap: Pcap::new(),
        ip_id: 0x1000,
    };
    let mut flows = Vec::new();

    let (q, r) = payload::dns_pair(0x1d01, "www.example.com", ip("203.0.113.80"));
    let mut f = flow("dns4", "192.0.2.10", "198.51.100.53", 17, 53001, 53, 1);
    f.domain = Some("www.example.com");
    flows.push(b.udp_exchange(f, &q, &r));

    let mut f = flow("http", "192.0.2.10", "203.0.113.80", 6, 49152, 80, 2);
    f.image = Some(BROWSER);
    f.domain = Some("www.example.com");
    let ex = [
        (
            true,
            payload::http_get("www.example.com", "/canary-token/index.html"),
        ),
        (false, payload::http_ok("<p>test</p>\r\n")),
    ];
    flows.push(b.tcp_session(f, &ex));

    let mut f = flow("tls", "192.0.2.10", "203.0.113.44", 6, 49153, 443, 3);
    f.image = Some(BROWSER);
    f.domain = Some("secure.example.com");
    let ex = [
        (true, payload::tls_client_hello("secure.example.com")),
        (false, payload::tls_server_hello()),
    ];
    flows.push(b.tcp_session(f, &ex));

    let mut f = flow("ssh", "192.0.2.10", "198.51.100.22", 6, 49154, 22, 4);
    f.image = Some(SSH_EXE);
    let client_lists = [
        "curve25519-sha256,ecdh-sha2-nistp256,diffie-hellman-group14-sha256",
        "ssh-ed25519,rsa-sha2-512,rsa-sha2-256",
        "chacha20-poly1305@openssh.com,aes128-ctr,aes256-gcm@openssh.com",
        "chacha20-poly1305@openssh.com,aes128-ctr,aes256-gcm@openssh.com",
        "hmac-sha2-256-etm@openssh.com,hmac-sha2-256",
        "hmac-sha2-256-etm@openssh.com,hmac-sha2-256",
        "none,zlib@openssh.com",
        "none,zlib@openssh.com",
        "",
        "",
    ];
    let server_lists = [
        "curve25519-sha256,diffie-hellman-group14-sha256",
        "rsa-sha2-512,ssh-ed25519",
        "aes256-gcm@openssh.com,aes128-ctr",
        "aes256-gcm@openssh.com,aes128-ctr",
        "hmac-sha2-256",
        "hmac-sha2-256",
        "none",
        "none",
        "",
        "",
    ];
    let ex = [
        (false, payload::ssh_banner("TestServer_1.0")),
        (true, payload::ssh_banner("TestClient_1.0")),
        (true, payload::ssh_kexinit(3, client_lists)),
        (false, payload::ssh_kexinit(5, server_lists)),
    ];
    flows.push(b.tcp_session(f, &ex));

    let f = flow("icmp", "192.0.2.10", "198.51.100.1", 1, 8, 0, 5);
    flows.push(b.icmp_echo(f));

    let (q, r) = payload::dns_pair(0x1d02, "www.example.net", ip("2001:db8::80"));
    let mut f = flow("dns6", "2001:db8::10", "2001:db8::53", 17, 53002, 53, 6);
    f.domain = Some("www.example.net");
    flows.push(b.udp_exchange(f, &q, &r));

    let mut f = flow("canary", "192.0.2.10", "198.51.100.200", 6, 49160, 80, 7);
    f.image = Some(BROWSER);
    f.domain = Some("files.example.org");
    let ex = [
        (true, payload::http_get("files.example.org", "/admin/login")),
        (false, payload::http_ok("<form>login</form>\r\n")),
    ];
    flows.push(b.tcp_session(f, &ex));

    Scenario {
        pcap: b.pcap,
        flows,
    }
}

/// `YYYY-MM-DD`, `HH:MM:SS` and microseconds of a time (UTC).
fn civil(micros: i64) -> (String, String, i64) {
    let secs = micros.div_euclid(1_000_000);
    let us = micros.rem_euclid(1_000_000);
    let days = secs.div_euclid(86_400);
    let sod = secs.rem_euclid(86_400);
    // Howard Hinnant's civil_from_days.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    (
        format!("{y:04}-{m:02}-{d:02}"),
        format!("{:02}:{:02}:{:02}", sod / 3600, sod % 3600 / 60, sod % 60),
        us,
    )
}

fn port_name(port: u16) -> &'static str {
    match port {
        22 => "ssh",
        80 => "http",
        443 => "https",
        _ => "-",
    }
}

/// Wazuh alerts (the shape of Wazuh 4.x `alerts.json` lines) for the TCP
/// flows the Windows host opened: Sysmon event ID 3, network connection.
/// Generated here, not produced by a Wazuh manager; the rule ID is from
/// hushwatch's own range (100600 to 100799) and the description is ours.
pub fn wazuh_alerts(flows: &[GenFlow]) -> Vec<Value> {
    let mut out = Vec::new();
    for (i, f) in flows.iter().filter(|f| f.image.is_some()).enumerate() {
        // Sysmon logs the connection a little after the SYN.
        let t = f.start_micros + 500;
        let (date, time, us) = civil(t);
        let ms = us / 1000;
        out.push(json!({
            "timestamp": format!("{date}T{time}.{ms:03}+0000"),
            "rule": {
                "level": 3,
                "description": "hushwatch generated: Sysmon network connection",
                "id": "100601",
                "firedtimes": i + 1,
                "mail": false,
                "groups": ["windows", "sysmon", "sysmon_event3"]
            },
            "agent": { "id": "001", "name": WIN_HOST, "ip": "192.0.2.10" },
            "manager": { "name": "wazuh-lab" },
            "id": format!("{}.{}", t / 1_000_000, 1000 + i),
            "decoder": { "name": "windows_eventchannel" },
            "data": { "win": {
                "system": {
                    "providerName": "Microsoft-Windows-Sysmon",
                    "eventID": "3",
                    "systemTime": format!("{date}T{time}.{us:06}0Z"),
                    "computer": format!("{WIN_HOST}.testlab.example")
                },
                "eventdata": {
                    "utcTime": format!("{date} {time}.{ms:03}"),
                    "processId": format!("{}", 4200 + i),
                    "image": f.image,
                    "user": WIN_USER,
                    "protocol": if f.proto == 6 { "tcp" } else { "udp" },
                    "initiated": "true",
                    "sourceIsIpv6": if f.src.is_ipv6() { "true" } else { "false" },
                    "sourceIp": f.src.to_string(),
                    "sourceHostname": format!("{WIN_HOST}.testlab.example"),
                    "sourcePort": f.sport.to_string(),
                    "destinationIsIpv6": if f.dst.is_ipv6() { "true" } else { "false" },
                    "destinationIp": f.dst.to_string(),
                    "destinationHostname": f.domain.unwrap_or("-"),
                    "destinationPort": f.dport.to_string(),
                    "destinationPortName": port_name(f.dport)
                }
            }},
            "location": "EventChannel"
        }));
    }
    out
}

/// flowlanes `flow` events (its JSON output format, IANA element names)
/// for every flow, one record per direction, as a gateway exporting IPFIX
/// would send them.
pub fn flowlanes_events(flows: &[GenFlow]) -> Vec<Value> {
    let mut out = Vec::new();
    let mut seq = 0u64;
    for f in flows {
        let export_time = f.end_micros / 1_000_000 + 1;
        for c2s in [true, false] {
            let (src, dst) = if c2s { (f.src, f.dst) } else { (f.dst, f.src) };
            let mut fields = serde_json::Map::new();
            let (sk, dk) = if f.src.is_ipv4() {
                ("sourceIPv4Address", "destinationIPv4Address")
            } else {
                ("sourceIPv6Address", "destinationIPv6Address")
            };
            fields.insert(sk.into(), json!(src.to_string()));
            fields.insert(dk.into(), json!(dst.to_string()));
            fields.insert("protocolIdentifier".into(), json!(f.proto));
            if f.proto == 1 {
                // icmpTypeCodeIPv4: type * 256 + code (the echo reply is
                // type 0 on the way back).
                let t = if c2s { f.sport } else { 0 };
                fields.insert("icmpTypeCodeIPv4".into(), json!(t * 256 + f.dport));
            } else {
                let (sp, dp) = if c2s {
                    (f.sport, f.dport)
                } else {
                    (f.dport, f.sport)
                };
                fields.insert("sourceTransportPort".into(), json!(sp));
                fields.insert("destinationTransportPort".into(), json!(dp));
            }
            let (p, by) = if c2s {
                (f.packets_c2s, f.bytes_c2s)
            } else {
                (f.packets_s2c, f.bytes_s2c)
            };
            fields.insert("octetDeltaCount".into(), json!(by));
            fields.insert("packetDeltaCount".into(), json!(p));
            fields.insert("flowStartMilliseconds".into(), json!(f.start_micros / 1000));
            fields.insert("flowEndMilliseconds".into(), json!(f.end_micros / 1000));
            seq += 1;
            out.push(json!({
                "event": "flow",
                "exporter": "192.0.2.1",
                "version": 10,
                "domain": 0,
                "template_id": 256,
                "options": false,
                "export_time": export_time,
                "sequence": seq,
                "fields": Value::Object(fields)
            }));
        }
    }
    out
}

/// OpenCanary events (its JSON log format) for the canary flow: an HTTP
/// GET (logtype 3000, `LOG_HTTP_GET`).
pub fn opencanary_events(flows: &[GenFlow]) -> Vec<Value> {
    flows
        .iter()
        .filter(|f| f.name == "canary")
        .map(|f| {
            let (date, time, us) = civil(f.start_micros + 4_000);
            let stamp = format!("{date} {time}.{us:06}");
            json!({
                "dst_host": f.dst.to_string(),
                "dst_port": f.dport,
                "local_time": stamp,
                "local_time_adjusted": stamp,
                "logdata": {
                    "HOSTNAME": f.domain.unwrap_or(""),
                    "PATH": "/admin/login",
                    "SKIN": "nasLogin",
                    "USERAGENT": "hushwatch-testgen/0.1"
                },
                "logtype": 3000,
                "node_id": CANARY_NODE,
                "src_host": f.src.to_string(),
                "src_port": f.sport,
                "utc_time": stamp
            })
        })
        .collect()
}

/// JSON lines, one value per line, with a final newline.
pub fn json_lines(values: &[Value]) -> String {
    let mut s = String::new();
    for v in values {
        s.push_str(&v.to_string());
        s.push('\n');
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deterministic() {
        let a = scenario();
        let b = scenario();
        assert_eq!(a.pcap.bytes, b.pcap.bytes);
        assert_eq!(a.flows, b.flows);
    }

    #[test]
    fn shape() {
        let s = scenario();
        assert_eq!(s.flows.len(), 7);
        assert!(s.pcap.packets > 40);
        assert_eq!(wazuh_alerts(&s.flows).len(), 4);
        assert_eq!(flowlanes_events(&s.flows).len(), 14);
        assert_eq!(opencanary_events(&s.flows).len(), 1);
    }

    #[test]
    fn civil_time() {
        assert_eq!(
            civil(T0 + 7_004_000),
            ("2026-12-01".into(), "10:00:07".into(), 4_000)
        );
    }
}
