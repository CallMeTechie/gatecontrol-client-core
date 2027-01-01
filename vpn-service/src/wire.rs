//! Die Form der Konfiguration für wireguard.dll (`wireguard.h`), und was die DLL über die Gegenstelle sagt.

use crate::conf::Conf;
use std::net::{IpAddr, SocketAddr};

const INTERFACE: usize = 80;
const PEER: usize = 136;
const ALLOWED: usize = 24;
const V4: u16 = 2;
const V6: u16 = 23;
/// Ohne Lebenszeichen schläft ein unbenutzter Tunnel ein, und niemand merkt, dass der Server weg ist
const ALIVE: u16 = 25;

/// WIREGUARD_INTERFACE, WIREGUARD_PEER, WIREGUARD_ALLOWED_IP[]. Als u64, damit die Ausrichtung stimmt.
pub fn encode(c: &Conf, to: SocketAddr) -> Vec<u64> {
    let mut b = vec![0u8; INTERFACE + PEER + ALLOWED * c.allowed.len()];
    let mut put = |at: usize, bytes: &[u8]| b[at..at + bytes.len()].copy_from_slice(bytes);
    put(0, &(1u32 << 1 | 1 << 3).to_le_bytes()); // privater Schlüssel, Gegenstellen ersetzen
    put(6, &c.private_key.0);
    put(72, &1u32.to_le_bytes());
    let p = INTERFACE;
    let psk = if c.preshared_key.is_some() { 1 << 1 } else { 0 };
    put(p, &(1u32 | psk | 1 << 2 | 1 << 3 | 1 << 5).to_le_bytes());
    put(p + 8, &c.public_key.0);
    if let Some(k) = &c.preshared_key {
        put(p + 40, &k.0);
    }
    put(p + 72, &if c.keepalive == 0 { ALIVE } else { c.keepalive }.to_le_bytes());
    // SOCKADDR_INET: Familie, Port; v4: Adresse; v6: Flowinfo, Adresse
    put(p + 78, &to.port().to_be_bytes());
    match to.ip() {
        IpAddr::V4(a) => {
            put(p + 76, &V4.to_le_bytes());
            put(p + 80, &a.octets());
        }
        IpAddr::V6(a) => {
            put(p + 76, &V6.to_le_bytes());
            put(p + 84, &a.octets());
        }
    }
    put(p + 128, &(c.allowed.len() as u32).to_le_bytes());
    for (i, (ip, size)) in c.allowed.iter().enumerate() {
        let a = p + PEER + i * ALLOWED;
        match ip {
            IpAddr::V4(v) => {
                put(a, &v.octets());
                put(a + 16, &V4.to_le_bytes());
            }
            IpAddr::V6(v) => {
                put(a, &v.octets());
                put(a + 16, &V6.to_le_bytes());
            }
        }
        put(a + 18, &[*size]);
    }
    b.chunks_exact(8).map(|w| u64::from_le_bytes(w.try_into().unwrap_or_default())).collect()
}

/// Was die Gegenstelle bisher getan hat. `handshake`: Zeit des letzten, in der Zählung von Windows; 0: noch keiner.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Traffic {
    pub handshake: u64,
    pub sent: u64,
    pub received: u64,
}

/// Aus `WireGuardGetConfiguration`
pub fn traffic(words: &[u64]) -> Option<Traffic> {
    let p = INTERFACE / 8;
    Some(Traffic { sent: *words.get(p + 13)?, received: *words.get(p + 14)?, handshake: *words.get(p + 15)? })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::conf::parse;

    fn conf(more: &str) -> Conf {
        let k = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
        parse(&format!("[Interface]\nPrivateKey = {k}\nAddress = 10.8.0.2/32\n[Peer]\nPublicKey = {k}\nAllowedIPs = 10.98.1.0/24, ::/0\nEndpoint = vpn.example.com:51820\n{more}")).unwrap()
    }
    fn bytes(c: &Conf, to: &str) -> Vec<u8> {
        encode(c, to.parse().unwrap()).iter().flat_map(|w| w.to_le_bytes()).collect()
    }

    #[test]
    fn as_wireguard_h_has_it() {
        let b = bytes(&conf(""), "192.0.2.7:51820");
        assert_eq!(b.len(), 80 + 136 + 48);
        assert_eq!((b[0], &b[6..9], b[72]), (0b1010, &[0u8, 1, 2][..], 1));
        assert_eq!(b[80], 0b10_1101, "ohne weiteren Schlüssel");
        assert_eq!(b[88..91], [0, 1, 2]);
        assert_eq!(b[80 + 72..80 + 74], [25, 0], "ein Lebenszeichen auch dann, wenn die Konfiguration keines nennt");
        assert_eq!(b[80 + 76..80 + 84], [2, 0, 0xca, 0x6c, 192, 0, 2, 7]);
        assert_eq!(b[80 + 128], 2);
        assert_eq!((&b[216..220], &b[232..235]), (&[10u8, 98, 1, 0][..], &[2u8, 0, 24][..]));
        assert_eq!((&b[240..256], &b[256..259]), (&[0u8; 16][..], &[23u8, 0, 0][..]));
    }

    #[test]
    fn a_server_with_ipv6_and_another_key() {
        let k = "ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8=";
        let b = bytes(&conf(&format!("PresharedKey = {k}\nPersistentKeepalive = 10\n")), "[2001:db8::7]:443");
        assert_eq!((b[80], b[80 + 40], b[80 + 72]), (0b10_1111, 0x20, 10));
        assert_eq!(b[80 + 76..80 + 84], [23, 0, 1, 0xbb, 0, 0, 0, 0]);
        assert_eq!((&b[80 + 84..80 + 88], b[80 + 99]), (&[0x20u8, 1, 0x0d, 0xb8][..], 7));
    }

    #[test]
    fn what_the_other_end_did() {
        let mut w = encode(&conf(""), "192.0.2.7:1".parse().unwrap());
        (w[23], w[24], w[25]) = (5, 6, 7);
        assert_eq!(traffic(&w), Some(Traffic { handshake: 7, sent: 5, received: 6 }));
        assert_eq!(traffic(&w[..25]), None);
    }
}
