//! Eine eigene Namensabfrage für die Zeit der Sperre: Die von Windows läuft über einen anderen Dienst und ist dann zu.
//! Hier steht nur die Form der Nachrichten (RFC 1035); wer gefragt wird, sagt der Aufrufer. Eine gefälschte Antwort öffnet
//! nichts: HTTPS prüft danach das Zertifikat, WireGuard den Schlüssel.

use crate::conf;
use std::hash::{BuildHasher, RandomState};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, UdpSocket};
use std::sync::mpsc;
use std::time::{Duration, Instant};

pub const A: u16 = 1;
pub const AAAA: u16 = 28;
const CNAME: u16 = 5;
const IN: u16 = 1;
/// So viele Verweise auf andere Namen werden verfolgt
const HOPS: usize = 8;
/// So viele Namensserver werden höchstens gefragt
const SERVERS: usize = 6;

/// Die Frage nach `name`. None: kein Name, den man fragen kann.
pub fn question(id: u16, name: &str, kind: u16) -> Option<Vec<u8>> {
    if !conf::is_name(name) {
        return None;
    }
    let mut q = Vec::with_capacity(name.len() + 18);
    q.extend(id.to_be_bytes());
    q.extend([1, 0, 0, 1, 0, 0, 0, 0, 0, 0]); // bitte ganz auflösen, eine Frage
    for l in name.split('.') {
        q.push(l.len() as u8);
        q.extend(l.as_bytes());
    }
    q.push(0);
    q.extend(kind.to_be_bytes());
    q.extend(IN.to_be_bytes());
    Some(q)
}

struct Reader<'a> {
    all: &'a [u8],
    at: usize,
}

impl Reader<'_> {
    fn bytes(&mut self, n: usize) -> Option<&[u8]> {
        let end = self.at.checked_add(n)?;
        let b = self.all.get(self.at..end)?;
        self.at = end;
        Some(b)
    }
    fn u16(&mut self) -> Option<u16> {
        self.bytes(2).map(|b| u16::from_be_bytes([b[0], b[1]]))
    }
    /// Ein Name, klein geschrieben. Verweise zeigen immer nach vorn in der Nachricht, sonst endete es nie.
    fn name(&mut self) -> Option<String> {
        let mut out = String::new();
        let (mut at, mut after, mut lowest) = (self.at, None, self.at);
        loop {
            let n = usize::from(*self.all.get(at)?);
            match n >> 6 {
                0 if n == 0 => break,
                0 => {
                    let l = self.all.get(at + 1..at + 1 + n)?;
                    if !out.is_empty() {
                        out.push('.');
                    }
                    out.extend(l.iter().map(|b| b.to_ascii_lowercase() as char));
                    if out.len() > 2 * 255 {
                        return None;
                    }
                    at += 1 + n;
                }
                3 => {
                    let to = (n & 0x3f) << 8 | usize::from(*self.all.get(at + 1)?);
                    after.get_or_insert(at + 2);
                    if to >= lowest {
                        return None;
                    }
                    (at, lowest) = (to, to);
                }
                _ => return None,
            }
        }
        self.at = after.unwrap_or(at + 1);
        Some(out)
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Reply {
    /// Gehört nicht zu dieser Frage, oder ist nicht zu lesen: auf die richtige weiter warten
    Other,
    /// Zu lang für ein Paket: über TCP noch einmal fragen
    Cut,
    /// Die Adressen. Leer: Es gibt keine.
    Found(Vec<IpAddr>),
}

/// Die Antwort auf `question(id, name, kind)`
pub fn answer(all: &[u8], id: u16, name: &str, kind: u16) -> Reply {
    read(all, id, &name.to_ascii_lowercase(), kind).unwrap_or(Reply::Other)
}

fn read(all: &[u8], id: u16, name: &str, kind: u16) -> Option<Reply> {
    let mut r = Reader { all, at: 0 };
    let (got, flags, questions, answers) = (r.u16()?, r.u16()?, r.u16()?, r.u16()?);
    r.bytes(4)?;
    // dieselbe Nummer, eine Antwort auf eine gewöhnliche Frage, und genau diese Frage
    if got != id || flags & 0xf800 != 0x8000 || questions != 1 || r.name()? != name || r.u16()? != kind || r.u16()? != IN {
        return None;
    }
    if flags & 0x0200 != 0 {
        return Some(Reply::Cut);
    }
    match flags & 0xf {
        0 => {}
        3 => return Some(Reply::Found(Vec::new())),
        _ => return None, // dieser Namensserver kann gerade nicht: vielleicht ein anderer
    }
    let (mut aliases, mut found) = (Vec::new(), Vec::new());
    for _ in 0..answers {
        let owner = r.name()?;
        let (t, class) = (r.u16()?, r.u16()?);
        r.bytes(4)?;
        let n = usize::from(r.u16()?);
        let start = r.at;
        let data = r.bytes(n)?.to_vec();
        if class != IN {
            continue;
        }
        if t == CNAME {
            let mut inner = Reader { all, at: start };
            aliases.push((owner, inner.name()?));
        } else if t == kind {
            let ip = match (kind, data.as_slice()) {
                (A, [a, b, c, d]) => IpAddr::V4(Ipv4Addr::new(*a, *b, *c, *d)),
                (AAAA, d) => IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(d).ok()?)),
                _ => return None,
            };
            found.push((owner, ip));
        }
    }
    // nur, was zum gefragten Namen gehört, auch über Verweise
    let mut names = vec![name.to_string()];
    for _ in 0..HOPS {
        let more: Vec<String> = aliases.iter().filter(|(o, to)| names.contains(o) && !names.contains(to)).map(|(_, to)| to.clone()).collect();
        if more.is_empty() {
            break;
        }
        names.extend(more);
    }
    Some(Reply::Found(found.into_iter().filter(|(o, a)| names.contains(o) && conf::usable(a)).map(|(_, a)| a).collect()))
}

/// Was in der Datei `hosts` zu diesem Namen steht. Windows sieht dort auch zuerst nach.
pub fn hosts(text: &str, name: &str) -> Vec<IpAddr> {
    text.lines()
        .filter_map(|l| {
            let mut words = l.split('#').next()?.split_whitespace();
            let ip: IpAddr = words.next()?.parse().ok()?;
            (words.any(|w| w.eq_ignore_ascii_case(name)) && conf::usable(&ip)).then_some(ip)
        })
        .collect()
}

fn exchange(server: SocketAddr, q: &[u8], id: u16, name: &str, kind: u16, until: Instant) -> Option<Vec<IpAddr>> {
    let any: SocketAddr = if server.is_ipv4() { (Ipv4Addr::UNSPECIFIED, 0).into() } else { (Ipv6Addr::UNSPECIFIED, 0).into() };
    let s = UdpSocket::bind(any).ok()?;
    s.connect(server).ok()?; // nur Antworten von dort
    s.send(q).ok()?;
    let mut b = [0u8; 4096];
    loop {
        let left = until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return None;
        }
        s.set_read_timeout(Some(left)).ok()?;
        let n = s.recv(&mut b).ok()?;
        match answer(&b[..n], id, name, kind) {
            Reply::Found(all) => return Some(all),
            Reply::Cut => break,
            Reply::Other => {}
        }
    }
    let left = || Some(until.saturating_duration_since(Instant::now())).filter(|l| !l.is_zero());
    let mut t = TcpStream::connect_timeout(&server, left()?).ok()?;
    t.set_read_timeout(left()).ok()?;
    t.set_write_timeout(left()).ok()?;
    t.write_all(&[&(q.len() as u16).to_be_bytes(), q].concat()).ok()?;
    let mut size = [0u8; 2];
    t.read_exact(&mut size).ok()?;
    let mut all = vec![0u8; usize::from(u16::from_be_bytes(size))];
    t.read_exact(&mut all).ok()?;
    match answer(&all, id, name, kind) {
        Reply::Found(all) => Some(all),
        _ => None,
    }
}

/// Fragt alle Namensserver zugleich nach IPv4 und IPv6. Es gilt der erste, der zu einer Familie antwortet, IPv4 zuerst.
pub fn lookup(name: &str, servers: &[SocketAddr], most: Duration) -> Vec<IpAddr> {
    let until = Instant::now() + most;
    let (tx, rx) = mpsc::channel();
    let mut asked = 0;
    for (i, server) in servers.iter().take(SERVERS).enumerate() {
        for kind in [A, AAAA] {
            let id = RandomState::new().hash_one((i, kind)) as u16;
            let Some(q) = question(id, name, kind) else { return Vec::new() };
            let (tx, name, server) = (tx.clone(), name.to_string(), *server);
            if std::thread::Builder::new().spawn(move || drop(tx.send((kind, exchange(server, &q, id, &name, kind, until))))).is_ok() {
                asked += 1;
            }
        }
    }
    let (mut v4, mut v6) = (None, None);
    while asked > 0 && (v4.is_none() || v6.is_none()) {
        let Ok((kind, r)) = rx.recv_timeout(until.saturating_duration_since(Instant::now())) else { break };
        asked -= 1;
        let place = if kind == A { &mut v4 } else { &mut v6 };
        // „gibt es nicht“ von einem zählt erst, wenn kein anderer etwas weiß
        if r.as_ref().is_some_and(|a| !a.is_empty()) {
            place.get_or_insert(r.unwrap_or_default());
        }
    }
    v4.unwrap_or_default().into_iter().chain(v6.unwrap_or_default()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const NAME: &str = "vpn.example.com";

    fn record(name: &[u8], kind: u16, data: &[u8]) -> Vec<u8> {
        [name, &kind.to_be_bytes(), &[0, 1, 0, 0, 0, 60], &(data.len() as u16).to_be_bytes(), data].concat()
    }
    fn reply(flags: u16, kind: u16, records: &[Vec<u8>]) -> Vec<u8> {
        let mut m = question(7, NAME, kind).unwrap();
        m[2..4].copy_from_slice(&flags.to_be_bytes());
        m[6..8].copy_from_slice(&(records.len() as u16).to_be_bytes());
        m.extend(records.concat());
        m
    }
    fn name(s: &str) -> Vec<u8> {
        s.split('.').flat_map(|l| [&[l.len() as u8], l.as_bytes()].concat()).chain([0]).collect()
    }
    const SAME: &[u8] = &[0xc0, 12];
    fn found(m: &[u8], kind: u16) -> Vec<String> {
        match answer(m, 7, "VPN.Example.com", kind) {
            Reply::Found(all) => all.iter().map(ToString::to_string).collect(),
            o => panic!("{o:?}"),
        }
    }

    #[test]
    fn asks_as_the_rfc_has_it() {
        let q = question(0x1234, NAME, A).unwrap();
        assert_eq!(q[..12], [0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
        assert_eq!(&q[12..], [name(NAME), vec![0, 1, 0, 1]].concat());
        for bad in ["", "a..b", "192.0.2.1", "x y", &"a".repeat(64)] {
            assert_eq!(question(1, bad, A), None, "{bad}");
        }
    }

    #[test]
    fn reads_addresses_also_of_another_name() {
        let m = reply(0x8180, A, &[record(SAME, A, &[192, 0, 2, 1]), record(SAME, A, &[127, 0, 0, 1]), record(&name("other.example.com"), A, &[192, 0, 2, 9])]);
        assert_eq!(found(&m, A), ["192.0.2.1"], "nicht dieser PC, und nicht, wonach niemand fragte");
        let m = reply(0x8180, A, &[record(SAME, CNAME, &name("host.example.net")), record(&name("HOST.example.net"), A, &[192, 0, 2, 2])]);
        assert_eq!(found(&m, A), ["192.0.2.2"]);
        let six = "2001:db8::7".parse::<Ipv6Addr>().unwrap().octets();
        assert_eq!(found(&reply(0x8180, AAAA, &[record(SAME, AAAA, &six)]), AAAA), ["2001:db8::7"]);
        assert!(found(&reply(0x8180, A, &[]), A).is_empty());
        assert!(found(&reply(0x8183, A, &[]), A).is_empty());
        assert_eq!(answer(&reply(0x8380, A, &[]), 7, NAME, A), Reply::Cut);
    }

    #[test]
    fn anything_else_is_not_the_answer() {
        let good = reply(0x8180, A, &[record(SAME, A, &[192, 0, 2, 1])]);
        assert_eq!(answer(&good, 8, NAME, A), Reply::Other);
        assert_eq!(answer(&good, 7, "vpn.example.org", A), Reply::Other);
        assert_eq!(answer(&good, 7, NAME, AAAA), Reply::Other);
        assert_eq!(answer(&question(7, NAME, A).unwrap(), 7, NAME, A), Reply::Other, "eine Frage");
        assert_eq!(answer(&reply(0x8182, A, &[]), 7, NAME, A), Reply::Other, "der Namensserver kann gerade nicht");
        assert_eq!(answer(&reply(0x8180, A, &[record(SAME, A, &[1, 2, 3])]), 7, NAME, A), Reply::Other);
        // ein Name, der auf sich selbst zeigt
        let here = question(7, NAME, A).unwrap().len() as u8;
        assert_eq!(answer(&reply(0x8180, A, &[record(&[0xc0, here], A, &[192, 0, 2, 1])]), 7, NAME, A), Reply::Other);
    }

    /// Ein Namensserver auf diesem PC. `cut`: über UDP passt die Antwort nicht.
    fn server(ip: [u8; 4], cut: bool) -> SocketAddr {
        let (u, t) = loop {
            let t = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            if let Ok(u) = UdpSocket::bind(t.local_addr().unwrap()) {
                break (u, t);
            }
        };
        let at = u.local_addr().unwrap();
        let reply = move |q: &[u8], cut: bool| {
            let kind = u16::from_be_bytes([q[q.len() - 4], q[q.len() - 3]]);
            let records = if kind == A && !cut { vec![record(SAME, A, &ip)] } else { vec![] };
            let mut m = reply(if cut { 0x8380 } else { 0x8180 }, kind, &records);
            m[..2].copy_from_slice(&q[..2]);
            m
        };
        std::thread::spawn(move || loop {
            let mut b = [0u8; 512];
            let (n, from) = u.recv_from(&mut b).unwrap();
            // zuerst eine, die nicht dazugehört
            let mut wrong = reply(&b[..n], false);
            wrong[0] ^= 1;
            u.send_to(&wrong, from).unwrap();
            u.send_to(&reply(&b[..n], cut), from).unwrap();
        });
        std::thread::spawn(move || {
            for s in t.incoming() {
                let (mut s, mut n) = (s.unwrap(), [0u8; 2]);
                s.read_exact(&mut n).unwrap();
                let mut q = vec![0u8; usize::from(u16::from_be_bytes(n))];
                s.read_exact(&mut q).unwrap();
                let m = reply(&q, false);
                s.write_all(&[&(m.len() as u16).to_be_bytes()[..], &m].concat()).unwrap();
            }
        });
        at
    }

    #[test]
    fn asks_all_servers_at_once() {
        let soon = Duration::from_millis(1500);
        let silent = UdpSocket::bind("127.0.0.1:0").unwrap();
        let none = silent.local_addr().unwrap();
        for cut in [false, true] {
            let at = server([192, 0, 2, 4], cut);
            assert_eq!(lookup(NAME, &[none, at], soon), ["192.0.2.4".parse::<IpAddr>().unwrap()], "{cut}");
        }
        let began = Instant::now();
        assert!(lookup(NAME, &[none], soon).is_empty());
        assert!(began.elapsed() < soon * 2);
        assert!(lookup("not a name", &[none], soon).is_empty() && lookup(NAME, &[], soon).is_empty());
    }

    #[test]
    fn the_hosts_file_counts_too() {
        let t = "# 192.0.2.9 vpn.example.com\r\n192.0.2.1\tother VPN.example.com # so\r\n127.0.0.1 vpn.example.com\r\n2001:db8::1 vpn.example.com\r\n192.0.2.2 vpn.example.com.example.org\r\nvpn.example.com\r\n";
        assert_eq!(hosts(t, NAME), ["192.0.2.1".parse::<IpAddr>().unwrap(), "2001:db8::1".parse().unwrap()]);
        assert!(hosts("", NAME).is_empty());
    }

    #[test]
    fn no_message_makes_it_panic_or_hang() {
        let good = reply(0x8180, A, &[record(SAME, CNAME, &name("host.example.net")), record(&name("host.example.net"), A, &[192, 0, 2, 2])]);
        for i in 0..good.len() {
            let _ = answer(&good[..i], 7, NAME, A);
            for b in [0, 1, 12, 0x3f, 0x40, 0xc0, 0xff] {
                let mut m = good.clone();
                m[i] = b;
                let _ = answer(&m, 7, NAME, A);
            }
        }
    }
}
