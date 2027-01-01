//! Die Konfiguration des VPN, wie sie der Server gibt. Streng gelesen: nur bekannte Felder, jedes höchstens einmal, genau eine
//! Gegenstelle. Ein Fehler nennt das Feld, nie seinen Wert.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const LONGEST: usize = 16 * 1024;
const MOST: usize = 256;

/// 32 Bytes, die nie in einer Ausgabe stehen.
#[derive(Clone, PartialEq, Eq)]
pub struct Key(pub [u8; 32]);

impl fmt::Debug for Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Key")
    }
}

/// Eine Adresse mit der Größe ihres Netzes
pub type Net = (IpAddr, u8);

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Host {
    Ip(IpAddr),
    Name(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Conf {
    pub private_key: Key,
    pub addresses: Vec<Net>,
    pub dns: Vec<IpAddr>,
    pub mtu: Option<u16>,
    pub public_key: Key,
    pub preshared_key: Option<Key>,
    pub allowed: Vec<Net>,
    pub endpoint: (Host, u16),
    pub keepalive: u16,
    /// Nur diese Ziele durch den Tunnel, nicht alles, was die Konfiguration zulässt. Kommt nicht vom Server, sondern vom Administrator.
    pub targets: Option<Vec<Target>>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Target {
    Net(Net),
    Name(String),
}

/// Je Zeile ein Netz, eine Adresse oder ein Name. Was sich nicht lesen lässt, macht alles ungültig: Ein Ziel, das still fehlt, ginge am
/// Tunnel vorbei.
pub fn targets(text: &str) -> Option<Vec<Target>> {
    let one = |t: &str| {
        let whole = || ip(t).map(|a| (a, if a.is_ipv4() { 32 } else { 128 }));
        match net(t).or_else(whole) {
            Some((a, size)) => Some(Target::Net((masked(a, size), size))),
            None => (t.contains('.') && is_name(t)).then(|| Target::Name(t.to_ascii_lowercase())),
        }
    };
    let all = text.lines().map(str::trim).filter(|t| !t.is_empty() && !t.starts_with('#')).map(one).collect::<Option<Vec<_>>>()?;
    (all.len() <= MOST).then_some(all)
}

impl Conf {
    /// Was durch den Tunnel geht, ohne die Namen. Das Netz des VPN und seine Namensserver gehören immer dazu.
    pub fn routes(&self) -> Vec<Net> {
        let Some(targets) = &self.targets else { return self.allowed.clone() };
        let mut all: Vec<Net> = targets.iter().filter_map(|t| if let Target::Net(n) = t { Some(*n) } else { None }).collect();
        all.extend(self.addresses.iter().filter(|(a, _)| a.is_ipv4()).map(|(a, _)| (masked(*a, 24), 24)));
        all.extend(self.dns.iter().map(|a| (*a, if a.is_ipv4() { 32 } else { 128 })));
        all
    }
    pub fn names(&self) -> Vec<String> {
        self.targets.iter().flatten().filter_map(|t| if let Target::Name(n) = t { Some(n.clone()) } else { None }).collect()
    }
}

/// Standard-Base64 mit Auffüllung, genau 32 Bytes, nicht nur Nullen.
fn key(text: &str) -> Option<Key> {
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
        bits = (bits << 6) | u32::from(v);
        have += 6;
        if have >= 8 {
            have -= 8;
            out[n] = (bits >> have) as u8;
            n += 1;
            bits &= (1 << have) - 1;
        }
    }
    (n == 32 && bits == 0 && out != [0; 32]).then_some(Key(out))
}

/// Nur Ziffern, ohne Vorzeichen und führende Null
fn number(text: &str, least: u16, most: u16) -> Option<u16> {
    let plain = !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit()) && (text == "0" || !text.starts_with('0'));
    plain.then(|| text.parse().ok()).flatten().filter(|n| (least..=most).contains(n))
}

fn ip(text: &str) -> Option<IpAddr> {
    text.parse().ok()
}

fn net(text: &str) -> Option<Net> {
    let (a, size) = text.split_once('/')?;
    let a = ip(a)?;
    Some((a, number(size, 0, if a.is_ipv4() { 32 } else { 128 })? as u8))
}

/// Steckt `a` in diesem Netz?
pub fn inside(a: &IpAddr, net: &Net) -> bool {
    a.is_ipv4() == net.0.is_ipv4() && masked(*a, net.1) == masked(net.0, net.1)
}

/// Die erste Adresse des Netzes
pub fn masked(a: IpAddr, size: u8) -> IpAddr {
    match a {
        IpAddr::V4(a) => Ipv4Addr::from(u32::from(a) & u32::MAX.checked_shl(32 - u32::from(size.min(32))).unwrap_or(0)).into(),
        IpAddr::V6(a) => Ipv6Addr::from(u128::from(a) & u128::MAX.checked_shl(128 - u32::from(size.min(128))).unwrap_or(0)).into(),
    }
}

/// Eine IPv4-Adresse, auch wenn sie in einer IPv6-Adresse steckt (`::ffff:a.b.c.d`, `::a.b.c.d`, `64:ff9b::a.b.c.d`)
fn plain(a: &IpAddr) -> IpAddr {
    let IpAddr::V6(v6) = a else { return *a };
    let s = v6.segments();
    let inside = matches!(s, [0, 0, 0, 0, 0, 0xffff, ..] | [0x64, 0xff9b, 0, 0, 0, 0, ..]) || (s[..6] == [0; 6] && s[6] != 0);
    if inside {
        IpAddr::V4(Ipv4Addr::from((u32::from(s[6]) << 16) | u32::from(s[7])))
    } else {
        *a
    }
}

/// Eine Adresse, die ein einzelner anderer Rechner haben kann. Gilt auch für alles, was ein Name ergibt: nach dem Auflösen prüfen.
pub fn usable(a: &IpAddr) -> bool {
    let a = &plain(a);
    let broadcast = matches!(a, IpAddr::V4(v) if v.is_broadcast());
    !a.is_unspecified() && !a.is_multicast() && !a.is_loopback() && !broadcast
}

fn list<T>(text: &str, one: impl Fn(&str) -> Option<T>) -> Option<Vec<T>> {
    let all = text.split(',').map(|x| one(x.trim())).collect::<Option<Vec<_>>>()?;
    (all.len() <= MOST).then_some(all)
}

/// Ein Name im DNS, wie man ihn eintippt: Buchstaben, Ziffern, Bindestrich. Endet er mit einer Zahl (auch `0x…`), läse Windows ihn
/// vielleicht als Adresse; `localhost` ist immer dieser PC.
pub fn is_name(s: &str) -> bool {
    let label = |l: &str| (1..=63).contains(&l.len()) && !l.starts_with('-') && !l.ends_with('-') && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-');
    let last = s.rsplit('.').next().unwrap_or_default().to_ascii_lowercase();
    let number = last.bytes().all(|b| b.is_ascii_digit()) || last.strip_prefix("0x").is_some_and(|h| h.bytes().all(|b| b.is_ascii_hexdigit()));
    s.len() <= 253 && s.split('.').all(label) && !number && last != "localhost"
}

fn endpoint(text: &str) -> Option<(Host, u16)> {
    let (host, port) = text.rsplit_once(':')?;
    let port = number(port, 1, u16::MAX)?;
    let host = match host.strip_prefix('[') {
        Some(v6) => Host::Ip(IpAddr::V6(v6.strip_suffix(']')?.parse::<Ipv6Addr>().ok()?)),
        None => match host.parse() {
            Ok(v4) => Host::Ip(IpAddr::V4(v4)),
            Err(_) if is_name(host) => Host::Name(host.to_ascii_lowercase()),
            Err(_) => return None,
        },
    };
    let fits = match &host {
        Host::Ip(a) => usable(a),
        Host::Name(_) => true,
    };
    fits.then_some((host, port))
}

pub fn parse(text: &str) -> Result<Conf, &'static str> {
    if text.len() > LONGEST {
        return Err("size");
    }
    let mut section = None;
    let mut seen: Vec<&'static str> = Vec::new();
    let (mut private_key, mut addresses, mut dns, mut mtu) = (None, None, Vec::new(), None);
    let (mut public_key, mut preshared_key, mut allowed, mut end, mut keepalive) = (None, None, None, None, 0);
    for line in text.strip_prefix('\u{feff}').unwrap_or(text).lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')) {
        if line.starts_with('[') {
            section = match (line, section) {
                ("[Interface]", None) => Some(false),
                ("[Peer]", Some(false)) => Some(true),
                _ => return Err("section"),
            };
            continue;
        }
        let (name, value) = line.split_once('=').ok_or("line")?;
        let (name, value) = (name.trim(), value.trim());
        let all = ["PrivateKey", "Address", "DNS", "MTU", "ListenPort", "PublicKey", "PresharedKey", "AllowedIPs", "Endpoint", "PersistentKeepalive"];
        let at = all.iter().position(|n| *n == name).ok_or("field")?;
        let name = all[at];
        if section != Some(at >= 5) {
            return Err("field");
        }
        if seen.contains(&name) {
            return Err("twice");
        }
        seen.push(name);
        match name {
            "PrivateKey" => private_key = Some(key(value).ok_or(name)?),
            "Address" => addresses = Some(list(value, |x| net(x).filter(|(a, _)| usable(a))).ok_or(name)?),
            "DNS" => dns = list(value, |x| ip(x).filter(usable)).ok_or(name)?,
            "MTU" => mtu = Some(number(value, 576, 9000).ok_or(name)?),
            // ein fester Port nützt hier nichts; geprüft wird er trotzdem
            "ListenPort" => drop(number(value, 0, u16::MAX).ok_or(name)?),
            "PublicKey" => public_key = Some(key(value).ok_or(name)?),
            "PresharedKey" => preshared_key = Some(key(value).ok_or(name)?),
            "AllowedIPs" => allowed = Some(list(value, net).ok_or(name)?),
            "Endpoint" => end = Some(endpoint(value).ok_or(name)?),
            _ => keepalive = number(value, 0, u16::MAX).ok_or(name)?,
        }
    }
    let addresses: Vec<Net> = addresses.ok_or("Address")?;
    // IPv6 braucht mindestens 1280
    if mtu.is_some_and(|m| m < 1280) && addresses.iter().any(|(a, _)| a.is_ipv6()) {
        return Err("MTU");
    }
    Ok(Conf {
        private_key: private_key.ok_or("PrivateKey")?,
        addresses,
        dns,
        mtu,
        public_key: public_key.ok_or("PublicKey")?,
        preshared_key,
        allowed: allowed.ok_or("AllowedIPs")?,
        endpoint: end.ok_or("Endpoint")?,
        keepalive,
        targets: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const K: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";

    fn text() -> String {
        format!("[Interface]\nPrivateKey = {K}\nAddress = 10.8.0.2/32\nDNS = 10.8.0.1\nMTU = 1420\n\n[Peer]\nPublicKey = {K}\nPresharedKey = {K}\nEndpoint = vpn.example.com:51820\nAllowedIPs = 0.0.0.0/0, ::/0\nPersistentKeepalive = 25\n")
    }

    #[test]
    fn reads_what_the_server_gives() {
        let c = parse(&text()).unwrap();
        assert_eq!(c.private_key, Key(std::array::from_fn(|i| i as u8)));
        assert_eq!((c.addresses, c.dns), (vec![("10.8.0.2".parse().unwrap(), 32)], vec!["10.8.0.1".parse().unwrap()]));
        assert_eq!((c.mtu, c.keepalive, c.allowed.len()), (Some(1420), 25, 2));
        assert_eq!(c.endpoint, (Host::Name("vpn.example.com".into()), 51820));
        // wie Windows schreibt, und ohne das, was fehlen darf
        let least = format!("\u{feff}[Interface]\r\nPrivateKey={K}\r\nAddress=10.8.0.2/24, fd00::2/64\r\n# x\r\n[Peer]\r\nPublicKey={K}\r\nAllowedIPs=10.8.0.0/24\r\nEndpoint=[2001:db8::1]:443");
        let c = parse(&least).unwrap();
        assert_eq!((c.addresses.len(), c.dns.len(), c.mtu, c.preshared_key, c.keepalive), (2, 0, None, None, 0));
        assert_eq!(c.endpoint, (Host::Ip("2001:db8::1".parse().unwrap()), 443));
    }

    #[test]
    fn only_some_targets() {
        let n = |a: &str, s| Target::Net((a.parse().unwrap(), s));
        assert_eq!(
            targets("# Büro\r\n10.20.1.5/16\r\n\r\n 192.0.2.7 \nfd00:1::/32\nDateien.example.com"),
            Some(vec![n("10.20.0.0", 16), n("192.0.2.7", 32), n("fd00:1::", 32), Target::Name("dateien.example.com".into())])
        );
        assert_eq!(targets("# nichts\n"), Some(vec![]));
        for bad in ["10.0.0.0/33", "10.0.0.0/08", "10.0.0", "nas", "x.example.com/24", "a b.example.com", "*.example.com", "10.0.0.0/8, 10.1.0.0/16"] {
            assert_eq!(targets(&format!("10.1.0.0/16\n{bad}")), None, "{bad}");
        }
        assert_eq!(targets(&"10.0.0.1\n".repeat(257)), None);

        let mut c = parse(&text()).unwrap();
        assert_eq!((c.routes(), c.names().len()), (c.allowed.clone(), 0));
        c.targets = targets("10.20.0.0/16\nx.example.com");
        let all: Vec<String> = c.routes().iter().map(|(a, s)| format!("{a}/{s}")).collect();
        assert_eq!((all.join(" ").as_str(), c.names()), ("10.20.0.0/16 10.8.0.0/24 10.8.0.1/32", vec!["x.example.com".to_string()]));
    }

    #[test]
    fn refuses_everything_else() {
        let t = text();
        for (from, to, err) in [
            ("vpn.example.com:51820", "vpn.example.com", "Endpoint"),
            ("vpn.example.com:51820", "vpn.example.com:0", "Endpoint"),
            ("vpn.example.com:51820", "vpn.example.com:65536", "Endpoint"),
            ("vpn.example.com:51820", "vpn.example.com:+1", "Endpoint"),
            ("vpn.example.com:51820", "999.1.1.1:1", "Endpoint"),
            ("vpn.example.com:51820", "127.0.0.1:1", "Endpoint"),
            ("vpn.example.com:51820", "0.0.0.0:1", "Endpoint"),
            ("vpn.example.com:51820", "[::ffff:127.0.0.1]:1", "Endpoint"),
            ("vpn.example.com:51820", "[::127.0.0.1]:1", "Endpoint"),
            ("vpn.example.com:51820", "[64:ff9b::127.0.0.1]:1", "Endpoint"),
            ("vpn.example.com:51820", "[::ffff:0:0]:1", "Endpoint"),
            ("vpn.example.com:51820", "[::1]:1", "Endpoint"),
            ("vpn.example.com:51820", "localhost:1", "Endpoint"),
            ("vpn.example.com:51820", "vpn.LOCALHOST:1", "Endpoint"),
            ("vpn.example.com:51820", "0x7f000001:1", "Endpoint"),
            ("vpn.example.com:51820", "127.0.0.0X1:1", "Endpoint"),
            ("vpn.example.com:51820", "2130706433:1", "Endpoint"),
            ("vpn.example.com:51820", "2001:db8::1:1", "Endpoint"),
            ("vpn.example.com:51820", "a b:1", "Endpoint"),
            ("vpn.example.com:51820", "-a.example.com:1", "Endpoint"),
            ("vpn.example.com:51820", "a..b:1", "Endpoint"),
            ("10.8.0.2/32", "10.8.0.2", "Address"),
            ("10.8.0.2/32", "10.8.0.2/33", "Address"),
            ("10.8.0.2/32", "010.8.0.2/32", "Address"),
            ("10.8.0.2/32", "", "Address"),
            ("10.8.0.2/32", "10.8.0.2/32,", "Address"),
            ("DNS = 10.8.0.1", "DNS = example.com", "DNS"),
            ("DNS = 10.8.0.1", "DNS = 0.0.0.0", "DNS"),
            ("DNS = 10.8.0.1", "PostUp = calc", "field"),
            ("DNS = 10.8.0.1", "Table = off", "field"),
            ("DNS = 10.8.0.1", "dns = 10.8.0.1", "field"),
            ("DNS = 10.8.0.1", "Endpoint = 1.1.1.1:1", "field"),
            ("DNS = 10.8.0.1", "DNS", "line"),
            ("DNS = 10.8.0.1", "Address = 10.8.0.3/32", "twice"),
            ("MTU = 1420", "MTU = 575", "MTU"),
            ("MTU = 1420", "MTU = 9001", "MTU"),
            ("MTU = 1420", "MTU = 01420", "MTU"),
            ("0.0.0.0/0, ::/0", "0.0.0.0/0, ::/129", "AllowedIPs"),
            ("PersistentKeepalive = 25", "PersistentKeepalive = -1", "PersistentKeepalive"),
            ("PersistentKeepalive = 25", "[Peer]", "section"),
            ("[Interface]", "[Peer]", "section"),
            ("[Peer]", "[Interface]", "section"),
            ("[Peer]", "", "field"),
            ("Hh8=", "Hh9=", "PrivateKey"),
            (K, "<PRIVATE_KEY>", "PrivateKey"),
            (K, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", "PrivateKey"),
        ] {
            assert!(t.contains(from), "{from}");
            assert_eq!(parse(&t.replacen(from, to, 1)), Err(err), "{to}");
        }
        for field in ["PrivateKey", "Address", "PublicKey", "AllowedIPs", "Endpoint"] {
            let without: String = t.lines().filter(|l| !l.starts_with(field)).map(|l| format!("{l}\n")).collect();
            assert_eq!(parse(&without), Err(field));
        }
        assert_eq!(parse(&format!("{t}#{}", "x".repeat(LONGEST))), Err("size"));
        let many = vec!["10.0.0.0/8"; MOST + 1].join(",");
        assert_eq!(parse(&t.replace("0.0.0.0/0, ::/0", &many)), Err("AllowedIPs"));
    }

    #[test]
    fn a_small_mtu_only_without_ipv6() {
        let t = text().replace("1420", "576");
        assert_eq!(parse(&t).unwrap().mtu, Some(576));
        let six = |mtu: &str| parse(&text().replace("1420", mtu).replace("10.8.0.2/32", "10.8.0.2/32, fd00::2/128")).map(|c| c.mtu);
        assert_eq!((six("1279"), six("1280")), (Err("MTU"), Ok(Some(1280))));
    }

    #[test]
    fn other_computers_only() {
        for a in ["192.0.2.1", "10.0.0.1", "2001:db8::1", "::ffff:192.0.2.1", "fd00::1"] {
            assert!(usable(&a.parse().unwrap()), "{a}");
        }
        for a in ["127.8.8.8", "::1", "::", "0.0.0.0", "255.255.255.255", "224.0.0.1", "ff02::1", "::ffff:127.0.0.1", "::ffff:0.0.0.0", "64:ff9b::7f00:1"] {
            assert!(!usable(&a.parse().unwrap()), "{a}");
        }
    }

    #[test]
    fn networks() {
        for (a, size, first) in [
            ("10.98.7.9", 24, "10.98.7.0"),
            ("10.98.7.9", 32, "10.98.7.9"),
            ("10.98.7.9", 0, "0.0.0.0"),
            ("2001:db8:1::5", 32, "2001:db8::"),
            ("2001:db8::5", 0, "::"),
        ] {
            assert_eq!(masked(a.parse().unwrap(), size), first.parse::<IpAddr>().unwrap(), "{a}/{size}");
            assert!(inside(&a.parse().unwrap(), &(first.parse().unwrap(), size)));
        }
        assert!(!inside(&"10.98.8.1".parse().unwrap(), &("10.98.7.0".parse().unwrap(), 24)));
        assert!(!inside(&"::1".parse().unwrap(), &("0.0.0.0".parse().unwrap(), 0)));
    }

    #[test]
    fn a_key_is_never_printed() {
        let said = format!("{:?}", parse(&text()).unwrap());
        assert!(!said.contains("AAEC") && !said.contains("1, 2, 3"), "{said}");
    }

    #[test]
    fn no_input_makes_it_panic() {
        let t = text();
        for i in (0..t.len()).filter(|i| t.is_char_boundary(*i)) {
            let _ = parse(&t[..i]);
            let _ = parse(&format!("{}\u{20ac}=[:/,{}", &t[..i], &t[i..]));
        }
    }
}
