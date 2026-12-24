//! Fixed messages with their template text and number. Every platform and
//! every build must give exactly these.
//!
//! The numbers can be checked without this crate:
//! `printf 'hushwatch-template\0\1\0\0\0%s' '<text>' | sha1sum | cut -c1-16`

use tw_template::{Field, template};

type Row = (
    &'static str,
    &'static [(&'static str, &'static str)],
    &'static str,
    &'static str,
);

#[rustfmt::skip]
const TABLE: &[Row] = &[
    (
        "Dec  4 10:00:00 atlas sshd[4711]: Failed password for zora from 192.0.2.5 port 51515 ssh2",
        &[("srcuser", "zora"), ("hostname", "atlas")],
        "<time> <host> sshd[<n>]: Failed password for <user> from <ip> port <n> ssh2",
        "fa77687bce0a9ba0",
    ),
    (
        "Dec  4 10:00:00 atlas sshd[4711]: Accepted password for zora from 2001:db8::5 port 51515 ssh2",
        &[("srcuser", "zora"), ("hostname", "atlas")],
        "<time> <host> sshd[<n>]: Accepted password for <user> from <ip> port <n> ssh2",
        "58e1946902d84dcf",
    ),
    (
        "Failed password for invalid user <ip> from 192.0.2.5 port 22 ssh2",
        &[],
        "Failed password for invalid user <<ip> from <ip> port <n> ssh2",
        "3043afe19b123967",
    ),
    (
        "Accepted publickey for zora from 192.0.2.5 port 40000 ssh2: ED25519 SHA256:abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG",
        &[("srcuser", "zora")],
        "Accepted publickey for <user> from <ip> port <n> ssh2: ED25519 <hash>",
        "4955a3c7e8dc6018",
    ),
    (
        "zora : TTY=pts/0 ; PWD=/home/zora ; USER=root ; COMMAND=/usr/bin/cat /etc/shadow",
        &[("srcuser", "zora")],
        "<user> : TTY=<v> ; PWD=<v> ; USER=<v> ; COMMAND=<v>",
        "44fbb13a042c5438",
    ),
    (
        "192.0.2.9 - - [04/Dec/2026:10:00:00 +0000] \"GET /a?id=1 HTTP/1.1\" 404 153 \"-\" \"curl/8.5.0\"",
        &[],
        "<ip> - - [<time>] \"GET <path> HTTP/<n>\" 404 <n> \"<v>\" \"<v>\"",
        "b4be2a05662265d0",
    ),
    (
        "[UFW BLOCK] IN=eth0 OUT= MAC=02:00:00:00:00:01:02:00:00:00:00:02:08:00 SRC=192.0.2.1 DST=198.51.100.2 PROTO=TCP SPT=40000 DPT=22 SYN",
        &[],
        "[UFW BLOCK] IN=<v> OUT= MAC=<v> SRC=<v> DST=<v> PROTO=TCP SPT=<v> DPT=<v> SYN",
        "c30d7cdf20041a8f",
    ),
    (
        "DHCPACK on 192.0.2.50 to 02:00:00:00:00:0a (kitchen-tablet) via br0",
        &[("client_hostname", "kitchen-tablet")],
        "DHCPACK on <ip> to <mac> (<host>) via br0",
        "e5a8fcfb70f56547",
    ),
    (
        "eth0: NIC Link is Down",
        &[],
        "eth0: NIC Link is Down",
        "35af5d24f8c39cf1",
    ),
    (
        "{\"ts\":1796119200.5,\"query\":\"www.example.com\",\"qtype_name\":\"A\",\"rcode_name\":\"NXDOMAIN\",\"answers\":[],\"rejected\":false}",
        &[],
        "{\"ts\":<v>,\"query\":\"<v>\",\"qtype_name\":\"A\",\"rcode_name\":\"NXDOMAIN\",\"answers\":[],\"rejected\":false}",
        "f56eb462ae42dd38",
    ),
    (
        "{\"answers\":[\"192.0.2.1\",\"192.0.2.2\"],\"TTLs\":[300.0,60.0],\"status\": 200}",
        &[],
        "{\"answers\":[<v>],\"TTLs\":[<v>],\"status\":200}",
        "e2744307165af56e",
    ),
    (
        "Event ID 4625: An account failed to log on.\r\n\tLogon Type:\t\t3\r\n\tSecurity ID:\t\tS-1-5-18\r\n\tStatus:\t\t0xC000006D\r\n\tLogon ID:\t\t0x3E7",
        &[],
        "Event ID 4625: An account failed to log on. Logon Type: 3 Security ID: <sid> Status: 0xc000006d Logon ID: <hex>",
        "4b78a990b26a80e1",
    ),
    (
        "Dec  4 10:00:00 Attic Gateway CEF:0|Ubiquiti|UniFi Network|10.0.1|401|WiFi Client Disconnected|3|UNIFIcategory=Monitoring UNIFIhost=Attic Gateway UNIFIclientAlias=Zora's Tablet 7 UNIFIclientIp=192.0.2.44 msg=Zora's Tablet 7 disconnected from Up Stairs AP.",
        &[("unifi_host", "Attic Gateway"), ("unifi_client_alias", "Zora's Tablet 7"), ("unifi_connected_to_device_name", "Up Stairs AP")],
        "<time> <host> CEF:0|Ubiquiti|UniFi Network|<v>|401|WiFi Client Disconnected|3|UNIFIcategory=Monitoring UNIFIhost=<v> UNIFIclientAlias=<v> UNIFIclientIp=<v> msg=<device> disconnected from <device>.",
        "0a6d0bad81989aab",
    ),
    (
        "CEF:0|Example|Box|1.0|7|Change|3|act=blocked cs1=the port is down now src=192.0.2.1",
        &[],
        "CEF:0|Example|Box|<v>|7|Change|3|act=blocked cs1=<v:down> src=<v>",
        "8faa9cb6fb8dd991",
    ),
    (
        "job 550e8400-e29b-41d4-a716-446655440000 took 35ms, 99.5% done, sum d41d8cd98f00b204e9800998ecf8427e",
        &[],
        "job <uuid> took <n>ms, <n>% done, sum <hex>",
        "ad6754d277bb4c89",
    ),
    (
        "atlas from atlas",
        &[("host", "atlas"), ("user", "atlas")],
        "<user> from <user>",
        "e431741afdcd0616",
    ),
    (
        "Büro-Gerät Süd ist €5 & 😀 teuer <b>",
        &[("device_name", "Büro-Gerät Süd")],
        "<device> ist €5 & 😀 teuer <<b>",
        "6f303752ac9d839b",
    ),
    (
        "CVE-2026-1234 KB5034441 %ASA-6-302013: Built connection 99 for 192.0.2.1/443",
        &[],
        "CVE-2026-1234 KB5034441 %ASA-6-302013: Built connection <n> for <ip>/<n>",
        "591ab71fed5cde87",
    ),
    (
        "at -5 code -5 rule 5710 status 1.5 port 443",
        &[],
        "at <n> code -5 rule 5710 status <n> port <n>",
        "cd6e6f16781d14e3",
    ),
    (
        "",
        &[],
        "",
        "0ec94c920e7fb053",
    ),
];

#[test]
fn fixed_messages_have_fixed_templates_and_numbers() {
    let mut wrong = 0;
    for (message, fields, text, id) in TABLE {
        let f: Vec<Field<'_>> = fields.iter().map(|(n, v)| Field::new(n, v)).collect();
        let t = template(message, &f);
        if t.text != *text || t.id.to_string() != *id {
            wrong += 1;
            println!(
                "message  {message:?}\nexpected {text:?} {id}\ngot      {:?} {}",
                t.text, t.id
            );
        }
    }
    assert_eq!(wrong, 0, "of {} rows", TABLE.len());
}
