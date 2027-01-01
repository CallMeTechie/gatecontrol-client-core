//! Die Internetsperre: was sie bei einer bestimmten Lage erlaubt. Alles andere ist zu, hinaus und herein, IPv4 und IPv6.
//! Hier steht nur, was gilt; wie Windows es durchsetzt, steht in `win/block.rs`.

use crate::conf::Net;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

pub const TCP: u8 = 6;
pub const UDP: u8 = 17;
pub const ICMP6: u8 = 58;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Block {
    /// Der Adapter des Tunnels, wie Windows ihn zählt
    pub tunnel: Option<u64>,
    /// Gegenstellen des VPN: genau Adresse und Port
    pub peers: Vec<SocketAddr>,
    /// Der GateControl-Server
    pub servers: Vec<SocketAddr>,
    /// Die Netze, in denen der PC selbst steckt (`nets.rs`)
    pub own: Vec<Net>,
}

/// Jede Bedingung muss zutreffen; nennt eine mehrere Werte, genügt einer davon.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Is {
    Loopback,
    Interface(u64),
    Protocol(u8),
    LocalPorts(Vec<u16>),
    RemotePort(u16),
    Remote(Vec<Net>),
    /// Nur dieser Dienst: sein Programm und seine Dienstkennung. Dieselbe Datei, von jemandem gestartet, ist nicht der Dienst.
    Service,
}

/// Das Heimnetz bleibt erreichbar, wie bei der App (`src/system/killswitch.js`).
const HOME: [(Ipv4Addr, u8); 3] = [(Ipv4Addr::new(10, 0, 0, 0), 8), (Ipv4Addr::new(172, 16, 0, 0), 12), (Ipv4Addr::new(192, 168, 0, 0), 16)];
/// Dasselbe Kabel oder WLAN, mit IPv6
const LINK: Net = (IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0)), 10);
/// Nachbarsuche von IPv6; ohne sie kommt kein Paket zum Router. Windows vergleicht die Art der Nachricht im Feld des eigenen Ports.
const NEIGHBOURS: [u16; 4] = [133, 134, 135, 136];

fn only(a: SocketAddr) -> Is {
    Is::Remote(vec![(a.ip(), if a.is_ipv4() { 32 } else { 128 })])
}

/// Was immer erlaubt ist, auch bevor der Dienst läuft: der PC selbst, die Adresse vom Router, die Nachbarsuche
pub fn basics(v6: bool) -> Vec<Vec<Is>> {
    let from_router = |here, there| vec![Is::Protocol(UDP), Is::LocalPorts(vec![here]), Is::RemotePort(there)];
    if v6 {
        vec![vec![Is::Loopback], vec![Is::Protocol(ICMP6), Is::LocalPorts(NEIGHBOURS.to_vec())], from_router(546, 547)]
    } else {
        vec![vec![Is::Loopback], from_router(68, 67)]
    }
}

/// Die vollständige Liste für eine Familie und eine Richtung
pub fn allowed(b: &Block, v6: bool, out: bool) -> Vec<Vec<Is>> {
    let mut all = basics(v6);
    all.extend(b.tunnel.map(|t| vec![Is::Interface(t)]));
    let home = HOME.iter().map(|(a, p)| (IpAddr::V4(*a), *p));
    let nets: Vec<Net> = home.chain([LINK]).chain(b.own.iter().copied()).filter(|(a, _)| a.is_ipv6() == v6).collect();
    // ohne Wert wäre die Bedingung keine: dann wäre alles erlaubt
    if !nets.is_empty() {
        all.push(vec![Is::Remote(nets)]);
    }
    all.extend(b.peers.iter().filter(|a| a.is_ipv6() == v6).map(|a| vec![Is::Service, Is::Protocol(UDP), only(*a), Is::RemotePort(a.port())]));
    if out {
        all.extend(b.servers.iter().filter(|a| a.is_ipv6() == v6).map(|a| vec![Is::Service, Is::Protocol(TCP), only(*a), Is::RemotePort(a.port())]));
        // die eigene Namensabfrage, wenn sich die Adresse des Servers geändert hat
        all.extend([UDP, TCP].map(|p| vec![Is::Service, Is::Protocol(p), Is::RemotePort(53)]));
    }
    all
}

/// Soll die Sperre stehen? Die Tabelle aus PROTOCOL.md.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Case {
    /// Die Richtlinie schreibt sie vor
    pub prescribed: bool,
    /// Die Person will sie
    pub wished: bool,
    /// Der Tunnel soll stehen: niemand hat bewusst getrennt, oder die Richtlinie verlangt ihn
    pub tunnel: bool,
    /// Der Notausgang hat sie ausgesetzt, bis das Verbinden wieder einmal gelingt
    pub suspended: bool,
}

impl Case {
    pub fn blocks(self) -> bool {
        !self.suspended && (self.prescribed || (self.wished && self.tunnel))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Ein Paket, und ob es durchkommt
    #[derive(Clone)]
    struct Packet {
        out: bool,
        service: bool,
        interface: u64,
        loopback: bool,
        protocol: u8,
        local: u16,
        remote: SocketAddr,
    }
    fn packet(remote: &str) -> Packet {
        Packet { out: true, service: false, interface: 1, loopback: false, protocol: TCP, local: 50000, remote: remote.parse().unwrap() }
    }
    fn passes(b: &Block, p: &Packet) -> bool {
        allowed(b, p.remote.is_ipv6(), p.out).iter().any(|all| {
            assert!(!all.is_empty(), "das ließe alles durch");
            all.iter().all(|is| match is {
                Is::Loopback => p.loopback,
                Is::Interface(i) => p.interface == *i,
                Is::Protocol(n) => p.protocol == *n,
                Is::LocalPorts(l) => l.contains(&p.local),
                Is::RemotePort(n) => p.remote.port() == *n,
                Is::Remote(nets) => {
                    assert!(!nets.is_empty());
                    nets.iter().any(|n| crate::conf::inside(&p.remote.ip(), n))
                }
                Is::Service => p.service,
            })
        })
    }
    fn block() -> Block {
        Block {
            tunnel: Some(7),
            peers: vec!["203.0.113.5:51820".parse().unwrap(), "[2001:db8::5]:51820".parse().unwrap()],
            servers: vec!["203.0.113.5:443".parse().unwrap(), "[2001:db8::5]:443".parse().unwrap()],
            own: vec![("198.51.100.0".parse().unwrap(), 24), ("2001:db8:1:2::".parse().unwrap(), 64)],
        }
    }

    #[test]
    fn closed_to_the_internet_open_at_home() {
        for b in [block(), Block::default()] {
            for out in [true, false] {
                for to in ["192.0.2.1:443", "192.0.2.1:53", "8.8.8.8:53", "172.32.0.1:80", "11.0.0.1:80", "[2001:db8:9::1]:443", "[fd00::1]:443"] {
                    assert!(!passes(&b, &Packet { out, ..packet(to) }), "{to}");
                }
                for to in ["10.1.2.3:445", "172.31.0.1:80", "192.168.178.1:53"] {
                    assert!(passes(&b, &Packet { out, ..packet(to) }), "{to}");
                }
                assert!(passes(&b, &Packet { out, loopback: true, ..packet("127.0.0.1:80") }));
                assert!(passes(&b, &Packet { out, protocol: UDP, local: 68, ..packet("255.255.255.255:67") }));
                assert!(passes(&b, &Packet { out, protocol: UDP, local: 546, ..packet("[ff02::1:2]:547") }));
                assert!(!passes(&b, &Packet { out, protocol: UDP, local: 546, ..packet("[2001:db8:9::1]:443") }));
                assert!(passes(&b, &Packet { out, ..packet("[fe80::1]:445") }));
                assert!(passes(&b, &Packet { out, protocol: ICMP6, local: 135, ..packet("[ff02::1]:0") }));
                assert!(!passes(&b, &Packet { out, protocol: ICMP6, local: 128, ..packet("[2001:db8:9::1]:0") }));
            }
        }
        for to in ["198.51.100.9:80", "[2001:db8:1:2::9]:80"] {
            assert!(passes(&block(), &packet(to)) && !passes(&Block::default(), &packet(to)));
        }
        assert!(passes(&block(), &Packet { interface: 7, ..packet("192.0.2.1:443") }), "durch den Tunnel geht alles");
    }

    #[test]
    fn the_way_to_the_server_is_for_the_service_only() {
        let b = block();
        for host in ["203.0.113.5", "[2001:db8::5]"] {
            let vpn = Packet { service: true, protocol: UDP, ..packet(&format!("{host}:51820")) };
            let web = Packet { service: true, ..packet(&format!("{host}:443")) };
            assert!(passes(&b, &vpn) && passes(&b, &Packet { out: false, ..vpn.clone() }) && passes(&b, &web));
            assert!(!passes(&b, &Packet { out: false, ..web.clone() }));
            for p in [vpn, web] {
                assert!(!passes(&b, &Packet { service: false, ..p.clone() }), "ein anderes Programm");
                assert!(!passes(&b, &Packet { protocol: if p.protocol == UDP { TCP } else { UDP }, ..p }));
            }
            assert!(!passes(&b, &Packet { service: true, ..packet(&format!("{host}:80")) }));
        }
        let name = Packet { service: true, protocol: UDP, ..packet("192.0.2.53:53") };
        assert!(passes(&b, &name) && !passes(&b, &Packet { out: false, ..name.clone() }) && !passes(&b, &Packet { service: false, ..name }));
    }

    #[test]
    fn when_it_blocks() {
        let c = Case::default();
        assert!(!c.blocks());
        assert!(Case { prescribed: true, ..c }.blocks(), "auch ohne Tunnel");
        assert!(Case { wished: true, tunnel: true, ..c }.blocks());
        assert!(!Case { wished: true, ..c }.blocks(), "wer bewusst trennt, ist nicht ausgesperrt");
        assert!(!Case { prescribed: true, wished: true, tunnel: true, suspended: true }.blocks());
    }
}
