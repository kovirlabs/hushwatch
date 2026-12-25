//! Which addresses tier 1 may touch: exactly one, on the internet, that is not
//! yours.

use ipnet::IpNet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Networks nobody on the internet has, from IANA's registries of special
/// addresses. For IPv6 it is the other way round: only 2000::/3 is given out,
/// and of it these are special.
const NOT_OUTSIDE: &[(&str, &str)] = &[
    ("0.0.0.0/8", "this network"),
    ("10.0.0.0/8", "private"),
    ("100.64.0.0/10", "shared by a provider's customers"),
    ("127.0.0.0/8", "this machine"),
    ("169.254.0.0/16", "link-local"),
    ("172.16.0.0/12", "private"),
    ("192.0.0.0/24", "reserved"),
    ("192.0.2.0/24", "documentation"),
    ("192.31.196.0/24", "reserved"),
    ("192.52.193.0/24", "reserved"),
    ("192.88.99.0/24", "reserved"),
    ("192.168.0.0/16", "private"),
    ("192.175.48.0/24", "reserved"),
    ("198.18.0.0/15", "for measurements"),
    ("198.51.100.0/24", "documentation"),
    ("203.0.113.0/24", "documentation"),
    ("224.0.0.0/4", "multicast"),
    ("240.0.0.0/4", "reserved"),
    // Teredo and others; the first holds an IPv4 address.
    ("2001::/23", "reserved"),
    ("2001:db8::/32", "documentation"),
    ("2002::/16", "another way to write an IPv4 address"),
    ("2620:4f:8000::/48", "reserved"),
    ("3fff::/20", "documentation"),
];

fn special(a: IpAddr) -> Option<&'static str> {
    if let IpAddr::V6(v) = a {
        if v.to_ipv4_mapped().is_some() || embeds(v) {
            return Some("another way to write an IPv4 address");
        }
        if v.is_loopback() {
            return Some("this machine");
        }
        if v.is_multicast() {
            return Some("multicast");
        }
        if v.segments()[0] & 0xfe00 == 0xfc00 {
            return Some("private");
        }
        if v.segments()[0] & 0xffc0 == 0xfe80 {
            return Some("link-local");
        }
        if v.segments()[0] & 0xe000 != 0x2000 {
            return Some("reserved");
        }
    }
    let hit = |n: &str| n.parse::<IpNet>().is_ok_and(|n| n.contains(&a));
    NOT_OUTSIDE
        .iter()
        .find(|(n, _)| hit(n))
        .map(|(_, why)| *why)
}

/// An IPv4 address at the end of an IPv6 one, as translators write it.
fn embeds(v: Ipv6Addr) -> bool {
    let s = v.segments();
    // ::a.b.c.d, 64:ff9b::/96 and 64:ff9b:1::/48, and ISATAP.
    s[..6] == [0; 6] && (s[6], s[7]) != (0, 0) && !v.is_loopback()
        || (s[0], s[1]) == (0x64, 0xff9b)
        || matches!((s[4], s[5]), (0 | 0x200, 0x5efe))
}

fn documentation(a: IpAddr) -> bool {
    match a {
        IpAddr::V4(v) => v.is_documentation(),
        IpAddr::V6(v) => (v.segments()[0], v.segments()[1]) == (0x2001, 0xdb8),
    }
}

/// The address in `text`, if tier 1 may block it. It has to be written in the
/// one usual way, so that nothing downstream can read it as something else.
/// `lab` lets addresses for documentation pass, which nobody has.
pub fn outside(text: &str, own: &[IpNet], lab: bool) -> Result<IpAddr, String> {
    let a: IpAddr = text.parse().map_err(|_| {
        if text.contains('/') || text.contains('-') || text.contains(',') {
            "it is not one single address".to_string()
        } else {
            "it is not an address".to_string()
        }
    })?;
    if a.to_string() != text {
        return Err("the address is not written in the usual way".into());
    }
    may(a, own, lab).map(|()| a)
}

/// The same for an address that has been read already.
pub fn may(a: IpAddr, own: &[IpNet], lab: bool) -> Result<(), String> {
    if let Some(why) = special(a)
        && !(lab && documentation(a))
    {
        return Err(format!("it is not an address on the internet: {why}"));
    }
    if own.iter().any(|n| n.contains(&a)) {
        return Err("it is your own public address".into());
    }
    if a == IpAddr::V4(Ipv4Addr::UNSPECIFIED) {
        return Err("it is no address".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_address_on_the_internet() {
        for a in ["8.8.4.4", "1.0.0.1", "2606:4700::1", "2a00::5"] {
            assert_eq!(outside(a, &[], false).unwrap().to_string(), a);
        }
    }

    #[test]
    fn nothing_else() {
        let bad = [
            // Private, own and special.
            "10.1.2.3",
            "172.16.0.1",
            "172.31.255.255",
            "192.168.1.1",
            "100.64.0.1",
            "127.0.0.1",
            "127.9.9.9",
            "169.254.1.1",
            "224.0.0.251",
            "239.1.1.1",
            "240.0.0.1",
            "255.255.255.255",
            "0.0.0.0",
            "0.1.2.3",
            "192.0.0.1",
            "192.88.99.1",
            "198.18.0.1",
            "198.19.255.255",
            "192.0.2.1",
            "198.51.100.1",
            "203.0.113.1",
            "::",
            "::1",
            "fe80::1",
            "fc00::1",
            "fd12::1",
            "ff02::1",
            "2001:db8::1",
            "3fff::1",
            "100::1",
            "4000::1",
            "fec0::1",
            // IPv4 in other clothes, private and not.
            "::ffff:10.0.0.1",
            "::ffff:8.8.8.8",
            "::ffff:a00:1",
            "::8.8.8.8",
            "::a00:1",
            "64:ff9b::808:808",
            "64:ff9b:1::a00:1",
            "2002:a00:1::1",
            "2002:808:808::1",
            "2001:0:808:808::1",
            "2a00::5efe:a00:1",
            "2a00::200:5efe:808:808",
            // Not one address, or not written the usual way.
            "8.8.8.0/24",
            "8.8.8.8/32",
            "0.0.0.0/0",
            "::/0",
            "8.8.8.8-8.8.8.9",
            "8.8.8.8,1.1.1.1",
            "8.8.8.8 ",
            " 8.8.8.8",
            "8.8.8.8\n",
            "8.8.8.8:80",
            "[2a00::5]",
            "fe80::1%eth0",
            "2A00::5",
            "2a00:0::5",
            "2a00:0:0:0:0:0:0:5",
            "010.0.0.1",
            "8.8.8.010",
            "0x8.8.8.8",
            "134744072",
            "8.8.8",
            "8.8.8.8.",
            "",
            "localhost",
            "example.com",
            "all",
        ];
        for a in bad {
            assert!(outside(a, &[], false).is_err(), "{a:?} passed");
        }
    }

    #[test]
    fn not_your_own() {
        let own = [
            "9.9.9.0/28".parse().unwrap(),
            "2a00:1::/48".parse().unwrap(),
        ];
        assert!(outside("9.9.9.5", &own, false).is_err());
        assert!(outside("2a00:1::77", &own, false).is_err());
        assert!(outside("9.9.9.16", &own, false).is_ok());
    }

    #[test]
    fn the_lab_gets_documentation_and_no_more() {
        for a in ["192.0.2.1", "198.51.100.1", "203.0.113.1", "2001:db8::1"] {
            assert!(outside(a, &[], true).is_ok(), "{a}");
        }
        for a in [
            "10.0.0.1",
            "127.0.0.1",
            "::ffff:192.0.2.1",
            "fe80::1",
            "2002:c000:201::1",
        ] {
            assert!(outside(a, &[], true).is_err(), "{a}");
        }
        let own = ["192.0.2.0/24".parse().unwrap()];
        assert!(outside("192.0.2.1", &own, true).is_err());
    }
}
