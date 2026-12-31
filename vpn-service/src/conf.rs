//! Die Konfiguration aus dem eigenen Bestand des Dienstes (nie von der App) und ihre Form für wireguard.dll.

use std::net::Ipv4Addr;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Conf {
    pub private_key: [u8; 32],
    pub address: Ipv4Addr,
    pub prefix: u8,
    pub dns: Ipv4Addr,
    pub public_key: [u8; 32],
    pub preshared_key: Option<[u8; 32]>,
    pub allowed: Vec<(Ipv4Addr, u8)>,
    pub endpoint: (Ipv4Addr, u16),
    pub keepalive: u16,
}

/// Standard-Base64 mit Auffüllung, genau 32 Bytes.
fn key(text: &str) -> Option<[u8; 32]> {
    let t = text.as_bytes();
    if t.len() != 44 || t[43] != b'=' {
        return None;
    }
    let mut out = [0u8; 32];
    let (mut bits, mut have, mut n) = (0u32, 0, 0);
    for c in &t[..43] {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        };
        bits = (bits << 6) | v as u32;
        have += 6;
        if have >= 8 {
            have -= 8;
            out[n] = (bits >> have) as u8;
            n += 1;
            bits &= (1 << have) - 1;
        }
    }
    (n == 32 && bits == 0).then_some(out)
}

fn net(text: &str) -> Option<(Ipv4Addr, u8)> {
    let (ip, prefix) = text.trim().split_once('/')?;
    let prefix = prefix.parse().ok().filter(|p| *p <= 32)?;
    Some((ip.parse().ok()?, prefix))
}

/// Genau eine Gegenstelle, nur IPv4. Der Name des Fehlers sagt, was fehlt, nie einen Wert.
pub fn parse(text: &str) -> Result<Conf, &'static str> {
    let mut section = "";
    let (mut private_key, mut address, mut dns, mut public_key, mut psk, mut allowed, mut endpoint, mut keepalive) =
        (None, None, None, None, None, None, None, 0);
    for line in text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')) {
        if line.starts_with('[') {
            section = match line {
                "[Interface]" if section.is_empty() => "i",
                "[Peer]" if section == "i" => "p",
                _ => return Err("section"),
            };
            continue;
        }
        let (name, value) = line.split_once('=').ok_or("line")?;
        let value = value.trim();
        match (section, name.trim()) {
            ("i", "PrivateKey") => private_key = Some(key(value).ok_or("PrivateKey")?),
            ("i", "Address") => address = Some(net(value).ok_or("Address")?),
            ("i", "DNS") => dns = Some(value.parse().map_err(|_| "DNS")?),
            ("p", "PublicKey") => public_key = Some(key(value).ok_or("PublicKey")?),
            ("p", "PresharedKey") => psk = Some(key(value).ok_or("PresharedKey")?),
            ("p", "AllowedIPs") => allowed = Some(value.split(',').map(net).collect::<Option<Vec<_>>>().ok_or("AllowedIPs")?),
            ("p", "Endpoint") => {
                let (ip, port) = value.split_once(':').ok_or("Endpoint")?;
                endpoint = Some((ip.parse().map_err(|_| "Endpoint")?, port.parse().ok().filter(|p| *p != 0).ok_or("Endpoint")?));
            }
            ("p", "PersistentKeepalive") => keepalive = value.parse().map_err(|_| "PersistentKeepalive")?,
            _ => return Err("name"),
        }
    }
    let (address, prefix) = address.ok_or("Address")?;
    Ok(Conf {
        private_key: private_key.ok_or("PrivateKey")?,
        address,
        prefix,
        dns: dns.ok_or("DNS")?,
        public_key: public_key.ok_or("PublicKey")?,
        preshared_key: psk,
        allowed: allowed.ok_or("AllowedIPs")?,
        endpoint: endpoint.ok_or("Endpoint")?,
        keepalive,
    })
}

const INTERFACE: usize = 80;
const PEER: usize = 136;
const ALLOWED: usize = 24;

/// WIREGUARD_INTERFACE + WIREGUARD_PEER + WIREGUARD_ALLOWED_IP[]. Als u64, damit die Ausrichtung stimmt.
pub fn encode(c: &Conf) -> Vec<u64> {
    let mut b = vec![0u8; INTERFACE + PEER + ALLOWED * c.allowed.len()];
    let mut put = |at: usize, bytes: &[u8]| b[at..at + bytes.len()].copy_from_slice(bytes);
    put(0, &(1u32 << 1 | 1 << 3).to_le_bytes()); // privater Schlüssel, Gegenstellen ersetzen
    put(6, &c.private_key);
    put(72, &1u32.to_le_bytes());
    let p = INTERFACE;
    let psk = if c.preshared_key.is_some() { 1 << 1 } else { 0 };
    let alive = if c.keepalive > 0 { 1 << 2 } else { 0 };
    put(p, &(1u32 | psk | alive | 1 << 3 | 1 << 5).to_le_bytes());
    put(p + 8, &c.public_key);
    put(p + 40, &c.preshared_key.unwrap_or_default());
    put(p + 72, &c.keepalive.to_le_bytes());
    put(p + 76, &2u16.to_le_bytes());
    put(p + 78, &c.endpoint.1.to_be_bytes());
    put(p + 80, &c.endpoint.0.octets());
    put(p + 128, &(c.allowed.len() as u32).to_le_bytes());
    for (i, (ip, prefix)) in c.allowed.iter().enumerate() {
        let a = p + PEER + i * ALLOWED;
        put(a, &ip.octets());
        put(a + 16, &2u16.to_le_bytes());
        put(a + 18, &[*prefix]);
    }
    b.chunks(8).map(|w| u64::from_le_bytes(w.try_into().unwrap())).collect()
}

/// Aus WireGuardGetConfiguration: (letzter Handshake, gesendet, empfangen) der Gegenstelle.
pub fn stats(words: &[u64]) -> Option<(u64, u64, u64)> {
    let p = INTERFACE / 8;
    // Endpoint endet bei 104, danach TxBytes, RxBytes, LastHandshake
    Some((*words.get(p + 15)?, *words.get(p + 13)?, *words.get(p + 14)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text() -> String {
        let k = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
        format!("[Interface]\nPrivateKey = {k}\nAddress = 10.98.1.2/24\nDNS = 10.98.1.1\n\n[Peer]\nPublicKey = {k}\nPresharedKey = {k}\nAllowedIPs = 10.98.1.0/24, 10.99.0.0/16\nEndpoint = 127.0.0.1:51820\nPersistentKeepalive = 25\n")
    }

    #[test]
    fn reads_and_encodes() {
        let c = parse(&text()).unwrap();
        assert_eq!(c.private_key, std::array::from_fn(|i| i as u8));
        assert_eq!(c.allowed.len(), 2);
        let b: Vec<u8> = encode(&c).iter().flat_map(|w| w.to_le_bytes()).collect();
        assert_eq!(b.len(), 80 + 136 + 48);
        assert_eq!(b[6..38], c.private_key);
        assert_eq!(b[72], 1);
        assert_eq!(b[80 + 76..80 + 84], [2, 0, 0xca, 0x6c, 127, 0, 0, 1]);
        assert_eq!(b[80 + 128], 2);
        assert_eq!(b[216..220], [10, 98, 1, 0]);
        assert_eq!(b[216 + 16..216 + 19], [2, 0, 24]);
    }

    #[test]
    fn refuses() {
        let t = text();
        for (from, to, err) in [
            ("127.0.0.1:51820", "vpn.example.com:51820", "Endpoint"),
            ("127.0.0.1:51820", "127.0.0.1:0", "Endpoint"),
            ("10.98.1.2/24", "10.98.1.2/33", "Address"),
            ("DNS =", "PostUp =", "name"),
            ("[Peer]", "[Other]", "section"),
            ("Hh8=", "Hh9=", "PrivateKey"),
        ] {
            assert_eq!(parse(&t.replacen(from, to, 1)), Err(err), "{to}");
        }
        assert_eq!(parse(""), Err("Address"));
    }
}
