//! Eine eigene Namensabfrage für die Zeit der Sperre: Die von Windows läuft über einen anderen Dienst und ist dann zu.
//! Hier steht nur die Form der Nachrichten (RFC 1035); wer gefragt wird, sagt der Aufrufer. Eine gefälschte Antwort öffnet
//! nichts: HTTPS prüft danach das Zertifikat, WireGuard den Schlüssel.

use crate::conf;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const A: u16 = 1;
pub const AAAA: u16 = 28;
const CNAME: u16 = 5;
const IN: u16 = 1;
/// So viele Verweise auf andere Namen werden verfolgt
const HOPS: usize = 8;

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
