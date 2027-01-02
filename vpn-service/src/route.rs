//! Der Weg zum Server, am Tunnel vorbei. Hier steht nur, welcher es sein soll; gesetzt wird er in `win/tunnel.rs`.

use crate::conf::{inside, Net};
use serde::{Deserialize, Serialize};
use std::cmp::Reverse;
use std::net::IpAddr;
use std::sync::{Mutex, MutexGuard, PoisonError};

/// Eine Route des Dienstes, nur zu diesem einen Rechner
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Beside {
    pub to: IpAddr,
    pub via: IpAddr,
    /// Der Adapter, wie Windows ihn zählt
    pub interface: u64,
}

/// Eine Route, wie Windows sie nennt
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Row {
    pub to: Net,
    pub via: IpAddr,
    pub interface: u64,
    /// Zusammen mit der des Adapters. None: Der Adapter ist gerade nicht verbunden.
    pub metric: Option<u32>,
    /// Von jemandem gesetzt, nicht von Windows selbst
    pub set: bool,
}

impl Row {
    pub fn is(&self, b: &Beside) -> bool {
        self.set && is_host(self, b.to) && (self.via, self.interface) == (b.via, b.interface)
    }
}

/// Führt diese Route genau diesen einen Rechner in den eigenen Tunnel? Für den Server darf es die nicht geben.
pub fn leads_in(r: &Row, to: IpAddr, tunnel: u64) -> bool {
    r.set && r.interface == tunnel && is_host(r, to)
}

fn is_host(r: &Row, to: IpAddr) -> bool {
    r.to == (to, if to.is_ipv4() { 32 } else { 128 })
}

/// Welche Route der Dienst selbst braucht. None: keine.
/// `mine`: seine bisherige; `tunnel`: der eigene Adapter; `allowed`: was durch den Tunnel geht.
#[derive(Debug, PartialEq, Eq)]
pub enum Want {
    /// Gerade kein Netz: Was da ist, bleibt, bis es wieder eines gibt
    Wait,
    None,
    Some(Beside),
}

pub fn want(rows: &[Row], to: IpAddr, mine: Option<&Beside>, tunnel: u64, allowed: &[Net]) -> Want {
    let best = rows
        .iter()
        .filter(|r| r.interface != tunnel && !mine.is_some_and(|m| r.is(m)) && inside(&to, &r.to))
        .filter_map(|r| Some((r, r.metric?)))
        .min_by_key(|(r, metric)| (Reverse(r.to.1), *metric));
    let Some((best, _)) = best else { return Want::Wait };
    // Eine genauere gibt es nicht: Hat sie jemand anderes gesetzt, oder ist es dieser PC selbst, führt sie schon am Tunnel vorbei
    if is_host(best, to) || !allowed.iter().any(|n| inside(&to, n) && n.1 >= best.to.1) {
        return Want::None;
    }
    Want::Some(Beside { to, via: best.via, interface: best.interface })
}

type Keep = Box<dyn Fn(Option<Beside>) + Send + Sync>;

/// Welche Route dem Dienst gehört, auch über sein Ende hinaus. Gelöscht wird nur diese.
#[derive(Default)]
pub struct Ledger(Mutex<(Option<Beside>, Option<Keep>)>);

impl Ledger {
    fn inner(&self) -> MutexGuard<'_, (Option<Beside>, Option<Keep>)> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
    pub fn keeps(&self, mine: Option<Beside>, keep: Keep) {
        *self.inner() = (mine, Some(keep));
    }
    pub fn mine(&self) -> Option<Beside> {
        self.inner().0
    }
    /// Vor dem Anlegen und nach dem Löschen: Endet der Dienst dazwischen, steht lieber eine zu viel hier.
    pub fn is(&self, b: Option<Beside>) {
        let mut i = self.inner();
        if i.0 != b {
            i.0 = b;
            if let Some(k) = &i.1 {
                k(b);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TUNNEL: u64 = 9;

    fn row(to: &str, size: u8, via: &str, interface: u64, metric: u32) -> Row {
        Row { to: (to.parse().unwrap(), size), via: via.parse().unwrap(), interface, metric: Some(metric), set: false }
    }
    fn all() -> Vec<Row> {
        vec![
            row("0.0.0.0", 0, "0.0.0.0", TUNNEL, 0),
            row("0.0.0.0", 0, "192.168.1.1", 1, 50),
            row("0.0.0.0", 0, "192.168.2.1", 2, 30),
            row("192.168.2.0", 24, "0.0.0.0", 2, 281),
            row("192.168.2.7", 32, "0.0.0.0", 2, 281),
            row("::", 0, "fe80::1", 2, 30),
        ]
    }
    fn beside(to: &str, via: &str, interface: u64) -> Beside {
        Beside { to: to.parse().unwrap(), via: via.parse().unwrap(), interface }
    }
    fn go(rows: &[Row], to: &str, mine: Option<&Beside>, allowed: &[(&str, u8)]) -> Want {
        let allowed: Vec<Net> = allowed.iter().map(|(a, s)| (a.parse().unwrap(), *s)).collect();
        want(rows, to.parse().unwrap(), mine, TUNNEL, &allowed)
    }
    const FULL: &[(&str, u8)] = &[("0.0.0.0", 0), ("::", 0)];

    #[test]
    fn beside_the_tunnel_the_way_windows_would_go() {
        let w = beside("203.0.113.5", "192.168.2.1", 2);
        assert_eq!(go(&all(), "203.0.113.5", None, FULL), Want::Some(w));
        assert_eq!(go(&all(), "2001:db8::5", None, FULL), Want::Some(beside("2001:db8::5", "fe80::1", 2)));
        // die eigene von vorhin zählt nicht mit, sonst bliebe sie nach einem Wechsel des Netzes
        let mut rows = all();
        rows.push(Row { set: true, ..row("203.0.113.5", 32, "192.168.2.1", 2, 30) });
        assert_eq!(go(&rows, "203.0.113.5", Some(&w), FULL), Want::Some(w));
        rows[2].metric = None; // das Kabel ist ab
        assert_eq!(go(&rows, "203.0.113.5", Some(&w), FULL), Want::Some(beside("203.0.113.5", "192.168.1.1", 1)));
        rows[1].metric = None;
        assert_eq!(go(&rows, "203.0.113.5", Some(&w), FULL), Want::Wait);
    }

    /// Ein Ziel und der Server wechseln zusammen auf dieselbe Adresse: Die Route dorthin war schon da, bevor es der Server wurde.
    #[test]
    fn the_server_never_through_the_tunnel() {
        let mut rows = all();
        rows.push(Row { set: true, ..row("203.0.113.9", 32, "0.0.0.0", TUNNEL, 0) });
        let to = "203.0.113.9".parse().unwrap();
        let (gone, rest): (Vec<Row>, Vec<Row>) = rows.iter().partition(|r| leads_in(r, to, TUNNEL));
        assert_eq!((gone.len(), rest), (1, all()));
        // dieselbe Adresse als Ziel genannt: daran vorbei
        assert_eq!(go(&all(), "203.0.113.9", None, &[("203.0.113.9", 32)]), Want::Some(beside("203.0.113.9", "192.168.2.1", 2)));
        // nicht die von Windows selbst, nicht die eines anderen Adapters, nicht die zu einem Netz
        for r in [
            row("203.0.113.9", 32, "0.0.0.0", TUNNEL, 0),
            Row { set: true, ..row("203.0.113.9", 32, "0.0.0.0", 1, 0) },
            Row { set: true, ..row("203.0.113.8", 31, "0.0.0.0", TUNNEL, 0) },
        ] {
            assert!(!leads_in(&r, to, TUNNEL));
        }
    }

    #[test]
    fn none_when_it_is_not_needed() {
        assert_eq!(go(&all(), "203.0.113.5", None, &[("10.8.0.0", 24)]), Want::None, "führt nicht in den Tunnel");
        assert_eq!(go(&all(), "192.168.2.9", None, FULL), Want::None, "im eigenen Netz");
        assert_eq!(go(&all(), "192.168.2.9", None, &[("192.168.2.0", 24)]), Want::Some(beside("192.168.2.9", "0.0.0.0", 2)));
        assert_eq!(go(&all(), "192.168.2.7", None, &[("192.168.2.7", 32)]), Want::None, "dieser PC");
    }

    #[test]
    fn somebody_elses_route_is_used_and_stays() {
        let mut rows = all();
        rows.push(Row { set: true, ..row("203.0.113.5", 32, "192.168.1.254", 1, 50) });
        assert_eq!(go(&rows, "203.0.113.5", None, FULL), Want::None);
        // auch neben der eigenen: dann braucht es die eigene nicht mehr
        let mine = beside("203.0.113.5", "192.168.2.1", 2);
        rows.push(Row { set: true, ..row("203.0.113.5", 32, "192.168.2.1", 2, 30) });
        assert_eq!(go(&rows, "203.0.113.5", Some(&mine), FULL), Want::None);
        assert_eq!(rows.iter().filter(|r| r.is(&mine)).count(), 1, "gelöscht würde nur die eigene");
    }

    #[test]
    fn the_ledger_says_every_change_once() {
        let said = std::sync::Arc::new(Mutex::new(Vec::new()));
        let (l, s, b) = (Ledger::default(), said.clone(), beside("203.0.113.5", "192.168.2.1", 2));
        l.keeps(Some(b), Box::new(move |b| s.lock().unwrap().push(b.is_some())));
        assert_eq!(l.mine(), Some(b));
        l.is(Some(b));
        l.is(None);
        l.is(None);
        l.is(Some(b));
        assert_eq!(*said.lock().unwrap(), [false, true]);
    }
}
