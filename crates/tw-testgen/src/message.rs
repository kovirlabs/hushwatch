//! Generated log messages for the message-template tests (step T1).
//!
//! Each [`Kind`] is one kind of event. [`Kind::make`] writes the message
//! with random variable parts (names, addresses, numbers, times) and the
//! fields a decoder would have found in it. Two messages of one kind must
//! get the same template; messages of two kinds must not.
//!
//! The wording follows the public log formats of each program; every value
//! is invented. Addresses are documentation ranges (RFC 5737, RFC 3849),
//! domains are under `example.com` (RFC 2606), MACs are locally
//! administered, and names are built from random syllables.

/// A small fixed random number generator (SplitMix64), so that a seed gives
/// the same messages on every platform and with every Rust version.
#[derive(Clone, Debug)]
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Self {
        Rng(seed)
    }

    pub fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    /// A number in `lo..=hi`.
    pub fn range(&mut self, lo: u64, hi: u64) -> u64 {
        assert!(lo <= hi && hi - lo < u64::MAX);
        lo + self.next_u64() % (hi - lo + 1)
    }

    pub fn pick<'a, T: ?Sized>(&mut self, items: &[&'a T]) -> &'a T {
        items[self.range(0, items.len() as u64 - 1) as usize]
    }

    /// Lower-case hex with at least one digit and one letter.
    pub fn hex(&mut self, len: usize) -> String {
        assert!(len >= 2);
        loop {
            let s: String = (0..len)
                .map(|_| char::from(b"0123456789abcdef"[self.range(0, 15) as usize]))
                .collect();
            if s.bytes().any(|b| b.is_ascii_digit()) && s.bytes().any(|b| b.is_ascii_alphabetic()) {
                return s;
            }
        }
    }

    pub fn base64ish(&mut self, len: usize) -> String {
        const SET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        (0..len)
            .map(|_| char::from(SET[self.range(0, 63) as usize]))
            .collect()
    }

    pub fn uuid(&mut self) -> String {
        format!(
            "{}-{}-{}-{}-{}",
            self.hex(8),
            self.hex(4),
            self.hex(4),
            self.hex(4),
            self.hex(12)
        )
    }

    pub fn ipv4(&mut self) -> String {
        let net = self.pick(&["192.0.2", "198.51.100", "203.0.113"]);
        format!("{net}.{}", self.range(1, 254))
    }

    pub fn ipv6(&mut self) -> String {
        match self.range(0, 2) {
            0 => format!("2001:db8::{:x}", self.range(1, 0xffff)),
            1 => format!(
                "2001:db8:{:x}::{:x}",
                self.range(1, 0xffff),
                self.range(1, 0xffff)
            ),
            _ => {
                let g: Vec<String> = (0..6)
                    .map(|_| format!("{:x}", self.range(1, 0xffff)))
                    .collect();
                format!("2001:db8:{}", g.join(":"))
            }
        }
    }

    pub fn ip(&mut self) -> String {
        if self.range(0, 3) == 0 {
            self.ipv6()
        } else {
            self.ipv4()
        }
    }

    pub fn mac(&mut self) -> String {
        let g: Vec<String> = (0..5)
            .map(|_| format!("{:02x}", self.range(0, 255)))
            .collect();
        format!("02:{}", g.join(":"))
    }

    fn syllables(&mut self, n: usize) -> String {
        (0..n)
            .map(|_| {
                let c = self.pick(&["b", "d", "g", "k", "l", "m", "n", "r", "s", "t", "v", "z"]);
                let v = self.pick(&["a", "e", "i", "o", "u"]);
                format!("{c}{v}")
            })
            .collect()
    }

    /// An invented account name, sometimes with a digit, dot or hyphen.
    pub fn user(&mut self) -> String {
        let base = self.syllables(3);
        match self.range(0, 4) {
            0 => format!("{base}{}", self.range(1, 99)),
            1 => format!("{base}.{}", self.syllables(3)),
            2 => format!("{base}-{}", self.syllables(3)),
            _ => base,
        }
    }

    /// An invented host name without a domain.
    pub fn host(&mut self) -> String {
        let base = self.syllables(3);
        match self.range(0, 2) {
            0 => format!("{base}-{:02}", self.range(1, 99)),
            1 => format!("{}{}", base.to_uppercase(), self.range(1, 9)),
            _ => base,
        }
    }

    pub fn domain(&mut self) -> String {
        format!("{}.{}.example.com", self.syllables(3), self.syllables(4))
    }

    /// An invented device name as people type them: words, spaces, marks,
    /// letters outside ASCII.
    pub fn device(&mut self) -> String {
        let mut word = self.syllables(3);
        word[..1].make_ascii_uppercase();
        let thing = self.pick(&[
            "iPad",
            "Laptop",
            "TV",
            "Printer (big)",
            "Télé",
            "Watch",
            "Kamera Süd",
        ]);
        match self.range(0, 3) {
            0 => format!("{word}'s {thing}"),
            1 => format!("{word} {thing} {}", self.range(2, 99)),
            2 => word,
            _ => format!("{word} {thing}"),
        }
    }

    pub fn port(&mut self) -> u64 {
        self.range(1024, 65535)
    }

    pub fn pid(&mut self) -> u64 {
        self.range(2, 4_194_304)
    }

    fn hms(&mut self) -> String {
        format!(
            "{:02}:{:02}:{:02}",
            self.range(0, 23),
            self.range(0, 59),
            self.range(0, 59)
        )
    }

    fn month(&mut self) -> &'static str {
        self.pick(&[
            "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
        ])
    }

    /// `Dec  4 10:00:00`, the RFC 3164 form.
    pub fn time_syslog(&mut self) -> String {
        format!("{} {:>2} {}", self.month(), self.range(1, 28), self.hms())
    }

    /// `2026-12-04T10:00:00.123456+01:00` and its variants.
    pub fn time_iso(&mut self) -> String {
        let sep = self.pick(&["T", " "]);
        let frac = match self.range(0, 2) {
            0 => String::new(),
            1 => format!(".{:03}", self.range(0, 999)),
            _ => format!(".{:06}", self.range(0, 999_999)),
        };
        let zone = self.pick(&["", "Z", "+00:00", "-0500"]);
        format!(
            "{}-{:02}-{:02}{sep}{}{frac}{zone}",
            self.range(2020, 2039),
            self.range(1, 12),
            self.range(1, 28),
            self.hms()
        )
    }

    /// `04/Dec/2026:10:00:00 +0000`, the web-server form.
    pub fn time_clf(&mut self) -> String {
        format!(
            "{:02}/{}/{}:{} +0000",
            self.range(1, 28),
            self.month(),
            self.range(2020, 2039),
            self.hms()
        )
    }
}

/// A message and the fields a decoder would have found in it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Message {
    pub text: String,
    pub fields: Vec<(&'static str, String)>,
}

/// One kind of event.
#[derive(Clone, Copy, Debug)]
pub struct Kind {
    pub name: &'static str,
    make: fn(&mut Rng) -> Message,
}

impl Kind {
    pub fn make(&self, rng: &mut Rng) -> Message {
        (self.make)(rng)
    }
}

fn msg(text: String, fields: &[(&'static str, &str)]) -> Message {
    Message {
        text,
        fields: fields.iter().map(|(k, v)| (*k, (*v).to_string())).collect(),
    }
}

/// A syslog line of `program` on a random host.
fn syslog(r: &mut Rng, program: &str, body: &str, fields: &[(&'static str, &str)]) -> Message {
    let host = r.host();
    let mut m = msg(
        format!("{} {host} {program}[{}]: {body}", r.time_syslog(), r.pid()),
        fields,
    );
    m.fields.push(("hostname", host));
    m
}

fn sshd(r: &mut Rng, before: &str, middle: &str, after: &str) -> Message {
    let (user, ip, port) = (r.user(), r.ip(), r.port());
    let body = format!("{before} {user} {middle} {ip} port {port}{after}");
    syslog(r, "sshd", &body, &[("srcuser", &user), ("srcip", &ip)])
}

fn sshd_key(r: &mut Rng) -> Message {
    let hash = r.base64ish(43);
    sshd(
        r,
        "Accepted publickey for",
        "from",
        &format!(" ssh2: ED25519 SHA256:{hash}"),
    )
}

fn pam(r: &mut Rng, what: &str) -> Message {
    let user = r.user();
    let uid = r.range(1000, 60000);
    let body = format!("pam_unix(sshd:session): session {what} for user {user}(uid={uid})");
    syslog(r, "sshd", &body, &[("dstuser", &user)])
}

fn pam_failure(r: &mut Rng) -> Message {
    let (user, ip) = (r.user(), r.ip());
    let body = format!(
        "pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost={ip}  user={user}"
    );
    syslog(r, "sshd", &body, &[("dstuser", &user), ("srcip", &ip)])
}

fn sudo(r: &mut Rng, problem: &str) -> Message {
    let user = r.user();
    let dir = r.user();
    let cmd = r.pick(&["/usr/bin/apt update", "/bin/ls", "/usr/bin/cat /etc/hosts"]);
    let body = format!(
        "{user} : {problem}TTY=pts/{} ; PWD=/home/{dir} ; USER=root ; COMMAND={cmd}",
        r.range(0, 40)
    );
    let host = r.host();
    msg(
        format!("{} {host} sudo: {body}", r.time_syslog()),
        &[("srcuser", &user), ("hostname", &host)],
    )
}

fn web(r: &mut Rng, method: &str, status: u16) -> Message {
    let ip = r.ip();
    let path = match r.range(0, 3) {
        0 => "/".to_string(),
        1 => format!("/{}/{}?id={}&q={}", r.user(), r.user(), r.pid(), r.user()),
        2 => format!("/{}/{}", r.uuid(), r.user()),
        _ => format!("/{}.html", r.user()),
    };
    let referer = if r.range(0, 1) == 0 {
        "-".to_string()
    } else {
        format!("https://{}/", r.domain())
    };
    let agent = r.pick(&[
        "Mozilla/5.0 (X11; Linux x86_64) Gecko/20100101",
        "curl/8.5.0",
        "-",
    ]);
    msg(
        format!(
            "{ip} - - [{}] \"{method} {path} HTTP/{}\" {status} {} \"{referer}\" \"{agent}\"",
            r.time_clf(),
            r.pick(&["1.1", "2.0"]),
            r.range(0, 9_999_999)
        ),
        &[("srcip", &ip)],
    )
}

fn iptables(r: &mut Rng, verdict: &str, proto: &str) -> Message {
    let host = r.host();
    msg(
        format!(
            "{} {host} kernel: [{}.{:06}] [UFW {verdict}] IN=eth0 OUT= MAC={}:{}:08:00 SRC={} DST={} LEN={} TOS=0x00 PREC=0x00 TTL={} ID={} PROTO={proto} SPT={} DPT={} WINDOW={} RES=0x00 SYN URGP=0",
            r.time_syslog(),
            r.range(1, 9_999_999),
            r.range(0, 999_999),
            r.mac(),
            r.mac(),
            r.ipv4(),
            r.ipv4(),
            r.range(40, 1500),
            r.range(1, 255),
            r.range(1, 65535),
            r.port(),
            r.port(),
            r.port()
        ),
        &[("hostname", &host)],
    )
}

fn filterlog(r: &mut Rng, action: &str) -> Message {
    let body = format!(
        "action={action} dir=in iface=igb{} proto=tcp src={} dst={} sport={} dport={}",
        r.range(0, 9),
        r.ip(),
        r.ip(),
        r.port(),
        r.port()
    );
    syslog(r, "filterlog", &body, &[])
}

fn link(r: &mut Rng, state: &str) -> Message {
    let host = r.host();
    msg(
        format!(
            "{} {host} kernel: [{}.{:06}] igb 0000:03:00.0 eth0: NIC Link is {state}",
            r.time_syslog(),
            r.range(1, 999_999),
            r.range(0, 999_999)
        ),
        &[("hostname", &host)],
    )
}

fn dhcp(r: &mut Rng, verb: &str) -> Message {
    let (ip, mac, name) = (r.ipv4(), r.mac(), r.host());
    let body = format!("{verb} {ip} to {mac} ({name}) via br0");
    syslog(
        r,
        "dhcpd",
        &body,
        &[("srcip", &ip), ("client_hostname", &name)],
    )
}

fn dhcp_discover(r: &mut Rng) -> Message {
    let (mac, name) = (r.mac(), r.host());
    let body = format!("DHCPDISCOVER from {mac} ({name}) via br0");
    syslog(r, "dhcpd", &body, &[("client_hostname", &name)])
}

fn dns_json(r: &mut Rng, qtype: &str, rcode: &str, answered: bool) -> Message {
    let query = r.domain();
    let answers = if answered {
        let a: Vec<String> = (0..r.range(1, 4))
            .map(|_| format!("\"{}\"", r.ip()))
            .collect();
        let t: Vec<String> = a
            .iter()
            .map(|_| format!("{}.0", r.range(1, 9999)))
            .collect();
        format!(",\"answers\":[{}],\"TTLs\":[{}]", a.join(","), t.join(","))
    } else {
        String::new()
    };
    msg(
        format!(
            "{{\"ts\":{}.{:06},\"uid\":\"C{}\",\"id.orig_h\":\"{}\",\"id.orig_p\":{},\"id.resp_h\":\"{}\",\"id.resp_p\":53,\"proto\":\"udp\",\"query\":\"{query}\",\"qtype_name\":\"{qtype}\",\"rcode_name\":\"{rcode}\",\"AA\":false{answers},\"rejected\":false}}",
            r.range(1_700_000_000, 1_900_000_000),
            r.range(0, 999_999),
            r.hex(16),
            r.ip(),
            r.port(),
            r.ip(),
        ),
        &[("query", &query)],
    )
}

fn sid(r: &mut Rng) -> String {
    format!(
        "S-1-5-21-{}-{}-{}-{}",
        r.range(1, 4_000_000_000),
        r.range(1, 4_000_000_000),
        r.range(1, 4_000_000_000),
        r.range(500, 99_999)
    )
}

fn windows_logon(r: &mut Rng, event: u32, text: &str, logon: u32, tail: &str) -> Message {
    let (user, host, station) = (r.user(), r.host(), r.host());
    let ip = r.ip();
    msg(
        format!(
            "{} {host} Microsoft-Windows-Security-Auditing[{}]: Event ID {event}: {text}\r\n\r\nLogon Type:\t\t{logon}\r\n\r\nAccount:\r\n\tSecurity ID:\t\t{}\r\n\tAccount Name:\t\t{user}\r\n\tLogon ID:\t\t0x{}\r\n{tail}\r\nNetwork Information:\r\n\tWorkstation Name:\t{station}\r\n\tSource Network Address:\t{ip}\r\n\tSource Port:\t\t{}",
            r.time_iso(),
            r.pid(),
            sid(r),
            r.hex(6).to_uppercase(),
            r.port()
        ),
        &[
            ("win.eventdata.targetUserName", &user),
            ("win.eventdata.workstationName", &station),
            ("win.system.computer", &host),
            ("win.eventdata.ipAddress", &ip),
        ],
    )
}

fn windows_json(r: &mut Rng, id: u32) -> Message {
    let (user, host) = (r.user(), r.host());
    msg(
        format!(
            "{{\"win\":{{\"system\":{{\"eventID\":\"{id}\",\"systemTime\":\"{}\",\"computer\":\"{host}\",\"processID\":\"{}\"}},\"eventdata\":{{\"targetUserName\":\"{user}\",\"targetUserSid\":\"{}\",\"processId\":\"0x{}\"}}}}}}",
            r.time_iso(),
            r.pid(),
            sid(r),
            r.hex(3)
        ),
        &[
            ("win.eventdata.targetUserName", &user),
            ("win.system.computer", &host),
        ],
    )
}

/// The CEF line UniFi Network writes for a client event. Every name in it is
/// free text with spaces.
fn unifi_client(r: &mut Rng, id: u32, name: &str, tail: &str) -> Message {
    let (gateway, alias, host) = (r.device(), r.device(), r.host());
    let (ap, wifi) = (r.device(), r.device());
    msg(
        format!(
            "{} {gateway} CEF:0|Ubiquiti|UniFi Network|{}.{}.{}|{id}|{name}|3|UNIFIcategory=Monitoring UNIFIsubCategory=WiFi UNIFIhost={gateway} UNIFIconnectedToDeviceName={ap} UNIFIconnectedToDeviceIp={} UNIFIconnectedToDeviceMac={} UNIFIclientAlias={alias} UNIFIclientHostname={host} UNIFIclientIp={} UNIFIclientMac={} UNIFIwifiName={wifi} UNIFIwifiChannel={} UNIFIWiFiRssi=-{} UNIFIutcTime={} msg={alias} {tail} {wifi} on {ap}.",
            r.time_syslog(),
            r.range(9, 12),
            r.range(0, 9),
            r.range(0, 200),
            r.ip(),
            r.mac(),
            r.ip(),
            r.mac(),
            r.range(1, 165),
            r.range(30, 90),
            r.time_iso()
        ),
        &[
            ("unifi_host", &gateway),
            ("unifi_client_alias", &alias),
            ("unifi_client_hostname", &host),
            ("unifi_connected_to_device_name", &ap),
            ("unifi_wifi_name", &wifi),
        ],
    )
}

fn unifi_admin(r: &mut Rng) -> Message {
    let (gateway, admin) = (r.device(), r.device());
    let ip = r.ip();
    msg(
        format!(
            "{} {gateway} CEF:0|Ubiquiti|UniFi Network|{}.0.{}|544|Admin Accessed UniFi Network|1|UNIFIcategory=System UNIFIsubCategory=Admin UNIFIhost={gateway} UNIFIaccessMethod=web UNIFIadmin={admin} src={ip} UNIFIutcTime={} msg={admin} accessed UniFi Network using the web. Source IP: {ip}",
            r.time_syslog(),
            r.range(9, 12),
            r.range(0, 99),
            r.time_iso()
        ),
        &[("unifi_host", &gateway), ("unifi_admin", &admin)],
    )
}

fn unifi_threat(r: &mut Rng, act: &str) -> Message {
    let (gateway, client) = (r.device(), r.device());
    msg(
        format!(
            "{} {gateway} CEF:0|Ubiquiti|UniFi Network|{}.1.{}|201|Threat Detected|7|proto=TCP src={} spt={} dst={} dpt={} act={act} UNIFIcategory=Security UNIFIhost={gateway} UNIFIsrcClientAlias={client} UNIFIflowId={} msg=A network intrusion attempt from {client} was seen",
            r.time_syslog(),
            r.range(9, 12),
            r.range(0, 99),
            r.ip(),
            r.port(),
            r.ip(),
            r.port(),
            r.uuid()
        ),
        &[
            ("unifi_host", &gateway),
            ("unifi_src_client_alias", &client),
        ],
    )
}

fn unit(r: &mut Rng, text: &str) -> Message {
    let body = format!("session-{}.scope: {text}", r.range(1000, 99_999));
    syslog(r, "systemd", &body, &[])
}

fn job(r: &mut Rng, text: &str) -> Message {
    let user = r.user();
    let body = format!(
        "job {} of {user} {text} after {}ms, {}% done, {}.{} MB, checksum {}",
        r.uuid(),
        r.range(1, 99_999),
        r.range(0, 100),
        r.range(1, 999),
        r.range(0, 9),
        r.hex(64)
    );
    syslog(r, "backup", &body, &[("user", &user)])
}

/// Every kind of message. The order is fixed; add new kinds at the end.
pub const KINDS: &[Kind] = &[
    Kind {
        name: "sshd failed password",
        make: |r| sshd(r, "Failed password for", "from", " ssh2"),
    },
    Kind {
        name: "sshd accepted password",
        make: |r| sshd(r, "Accepted password for", "from", " ssh2"),
    },
    Kind {
        name: "sshd failed password, invalid user",
        make: |r| sshd(r, "Failed password for invalid user", "from", " ssh2"),
    },
    Kind {
        name: "sshd accepted key",
        make: sshd_key,
    },
    Kind {
        name: "sshd invalid user",
        make: |r| sshd(r, "Invalid user", "from", ""),
    },
    Kind {
        name: "pam opened",
        make: |r| pam(r, "opened"),
    },
    Kind {
        name: "pam closed",
        make: |r| pam(r, "closed"),
    },
    Kind {
        name: "pam failure",
        make: pam_failure,
    },
    Kind {
        name: "sudo",
        make: |r| sudo(r, ""),
    },
    Kind {
        name: "sudo refused",
        make: |r| sudo(r, "user NOT in sudoers ; "),
    },
    Kind {
        name: "web GET 200",
        make: |r| web(r, "GET", 200),
    },
    Kind {
        name: "web GET 404",
        make: |r| web(r, "GET", 404),
    },
    Kind {
        name: "web GET 500",
        make: |r| web(r, "GET", 500),
    },
    Kind {
        name: "web POST 200",
        make: |r| web(r, "POST", 200),
    },
    Kind {
        name: "ufw block tcp",
        make: |r| iptables(r, "BLOCK", "TCP"),
    },
    Kind {
        name: "ufw allow tcp",
        make: |r| iptables(r, "ALLOW", "TCP"),
    },
    Kind {
        name: "ufw block udp",
        make: |r| iptables(r, "BLOCK", "UDP"),
    },
    Kind {
        name: "firewall pass",
        make: |r| filterlog(r, "pass"),
    },
    Kind {
        name: "firewall block",
        make: |r| filterlog(r, "block"),
    },
    Kind {
        name: "link up",
        make: |r| link(r, "Up"),
    },
    Kind {
        name: "link down",
        make: |r| link(r, "Down"),
    },
    Kind {
        name: "dhcp ack",
        make: |r| dhcp(r, "DHCPACK on"),
    },
    Kind {
        name: "dhcp nak",
        make: |r| dhcp(r, "DHCPNAK on"),
    },
    Kind {
        name: "dhcp offer",
        make: |r| dhcp(r, "DHCPOFFER on"),
    },
    Kind {
        name: "dhcp discover",
        make: dhcp_discover,
    },
    Kind {
        name: "dns A",
        make: |r| dns_json(r, "A", "NOERROR", true),
    },
    Kind {
        name: "dns TXT",
        make: |r| dns_json(r, "TXT", "NOERROR", true),
    },
    Kind {
        name: "dns A, no such name",
        make: |r| dns_json(r, "A", "NXDOMAIN", false),
    },
    Kind {
        name: "dns A, server failure",
        make: |r| dns_json(r, "A", "SERVFAIL", false),
    },
    Kind {
        name: "windows 4624 type 3",
        make: |r| windows_logon(r, 4624, "An account was successfully logged on.", 3, ""),
    },
    Kind {
        name: "windows 4624 type 10",
        make: |r| windows_logon(r, 4624, "An account was successfully logged on.", 10, ""),
    },
    Kind {
        name: "windows 4625, bad password",
        make: |r| {
            windows_logon(
                r,
                4625,
                "An account failed to log on.",
                3,
                "Status:\t\t0xC000006D\r\nSub Status:\t\t0xC000006A",
            )
        },
    },
    Kind {
        name: "windows 4625, no such user",
        make: |r| {
            windows_logon(
                r,
                4625,
                "An account failed to log on.",
                3,
                "Status:\t\t0xC000006D\r\nSub Status:\t\t0xC0000064",
            )
        },
    },
    Kind {
        name: "windows json 4720",
        make: |r| windows_json(r, 4720),
    },
    Kind {
        name: "windows json 4726",
        make: |r| windows_json(r, 4726),
    },
    Kind {
        name: "unifi client connected",
        make: |r| unifi_client(r, 400, "WiFi Client Connected", "connected to"),
    },
    Kind {
        name: "unifi client disconnected",
        make: |r| unifi_client(r, 401, "WiFi Client Disconnected", "disconnected from"),
    },
    Kind {
        name: "unifi client roamed",
        make: |r| unifi_client(r, 402, "WiFi Client Roamed", "roamed within"),
    },
    Kind {
        name: "unifi admin",
        make: unifi_admin,
    },
    Kind {
        name: "unifi threat blocked",
        make: |r| unifi_threat(r, "blocked"),
    },
    Kind {
        name: "unifi threat allowed",
        make: |r| unifi_threat(r, "allowed"),
    },
    Kind {
        name: "unit succeeded",
        make: |r| unit(r, "Deactivated successfully."),
    },
    Kind {
        name: "unit failed",
        make: |r| unit(r, "Failed with result 'exit-code'."),
    },
    Kind {
        name: "job completed",
        make: |r| job(r, "completed"),
    },
    Kind {
        name: "job aborted",
        make: |r| job(r, "aborted"),
    },
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_seed_always_gives_the_same_messages() {
        for k in KINDS {
            let a = k.make(&mut Rng::new(7));
            assert_eq!(a, k.make(&mut Rng::new(7)), "{}", k.name);
            assert_ne!(a.text, k.make(&mut Rng::new(8)).text, "{}", k.name);
        }
        // First output of SplitMix64 for seed 0, from its reference code.
        assert_eq!(Rng::new(0).next_u64(), 0xe220_a839_7b1d_cdaf);
    }

    #[test]
    fn decoded_values_occur_in_their_message() {
        let mut r = Rng::new(3);
        for k in KINDS {
            let m = k.make(&mut r);
            for (name, value) in &m.fields {
                assert!(m.text.contains(value.as_str()), "{}: {name}", k.name);
            }
        }
    }
}
