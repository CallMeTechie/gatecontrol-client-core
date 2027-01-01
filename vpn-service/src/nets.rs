//! Das Netz, in dem der PC selbst steckt: bleibt bei aktiver Sperre erreichbar. Wie groß es ist, sagt der Router, in einem
//! fremden WLAN also ein Fremder. Deshalb gilt höchstens /24 (IPv4) und /64 (IPv6) um die eigene Adresse.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

const MOST_V4: u8 = 24;
const MOST_V6: u8 = 64;

/// Adresse und Länge, wie Windows sie nennt → das Netz für den Filter. None: ohne Bedeutung, oder ohnehin erlaubt (`block.rs`).
pub fn own(ip: IpAddr, prefix: u8) -> Option<(IpAddr, u8)> {
    match ip {
        IpAddr::V4(a) => {
            if prefix > 32 || a.is_loopback() || a.is_unspecified() || a.is_link_local() || a.is_private() || a.is_multicast() || a.is_broadcast() {
                return None;
            }
            let p = prefix.max(MOST_V4);
            Some((Ipv4Addr::from(u32::from(a) & (u32::MAX << (32 - p as u32))).into(), p))
        }
        IpAddr::V6(a) => {
            let link_local = a.segments()[0] & 0xffc0 == 0xfe80;
            if prefix > 128 || a.is_loopback() || a.is_unspecified() || a.is_multicast() || link_local || a.to_ipv4_mapped().is_some() {
                return None;
            }
            let p = prefix.max(MOST_V6);
            Some((Ipv6Addr::from(u128::from(a) & (u128::MAX << (128 - p as u32))).into(), p))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::own;

    fn net(ip: &str, prefix: u8) -> Option<String> {
        own(ip.parse().unwrap(), prefix).map(|(ip, p)| format!("{ip}/{p}"))
    }

    #[test]
    fn never_more_than_a_small_part() {
        for p in [0, 1, 8, 23, 24] {
            assert_eq!(net("203.0.113.77", p).as_deref(), Some("203.0.113.0/24"), "/{p}");
        }
        for p in [0, 1, 32, 48, 63, 64] {
            assert_eq!(net("2001:db8:1:2:3::4", p).as_deref(), Some("2001:db8:1:2::/64"), "/{p}");
        }
    }

    #[test]
    fn a_smaller_one_stays() {
        assert_eq!(net("203.0.113.77", 30).as_deref(), Some("203.0.113.76/30"));
        assert_eq!(net("203.0.113.77", 32).as_deref(), Some("203.0.113.77/32"));
        assert_eq!(net("2001:db8::5", 128).as_deref(), Some("2001:db8::5/128"));
        assert_eq!(net("fd00:1:2:3::5", 64).as_deref(), Some("fd00:1:2:3::/64"));
    }

    #[test]
    fn nothing_for_the_rest() {
        for ip in ["127.0.0.1", "0.0.0.0", "169.254.1.1", "10.1.2.3", "172.16.0.9", "192.168.1.2", "224.0.0.1", "255.255.255.255"] {
            assert_eq!(net(ip, 8), None, "{ip}");
        }
        for ip in ["::1", "::", "fe80::1", "febf::1", "ff02::1", "::ffff:203.0.113.7"] {
            assert_eq!(net(ip, 64), None, "{ip}");
        }
        assert_eq!(net("203.0.113.77", 33), None);
        assert_eq!(net("2001:db8::5", 129), None);
    }
}
