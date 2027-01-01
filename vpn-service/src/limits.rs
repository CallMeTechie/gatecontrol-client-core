//! Obergrenzen je Konto, damit niemand die anderen aussperrt.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

/// So viele Verbindungen nimmt der Dienst zugleich an
pub const INSTANCES: usize = 16;
/// So viele davon je Konto. Dazu kommt für jedes Konto eine nur zum Trennen.
pub const CONNECTIONS: usize = 4;
pub const PER_MINUTE: usize = 30;
pub const SWITCHES_PER_MINUTE: usize = 10;
/// Der Stand, regelmäßig abgefragt, auch von mehreren Fenstern
pub const STATUS_PER_MINUTE: usize = 240;
/// Darüber wartet jedes weitere Trennen kurz. Abgelehnt wird es nie.
pub const DISCONNECTS_PER_MINUTE: usize = 30;
const ACCOUNTS: usize = 64;
const MINUTE: Duration = Duration::from_secs(60);

#[derive(Default)]
struct Account {
    open: usize,
    extra: bool,
    messages: Vec<Instant>,
    switches: Vec<Instant>,
    status: Vec<Instant>,
    disconnects: Vec<Instant>,
}

/// Jede Art zählt für sich: Wer viel fragt oder Unsinn schickt, kann trotzdem trennen.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Status,
    Disconnect,
    Other,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Pace {
    Now,
    Later,
    No,
}

#[derive(Clone, Default)]
pub struct Limits(Arc<Mutex<HashMap<String, Account>>>);

/// Ein Platz; er wird frei, sobald die Verbindung endet.
pub struct Place {
    of: Limits,
    account: String,
    extra: bool,
}

impl Drop for Place {
    fn drop(&mut self) {
        let extra = self.extra;
        self.of.with(&self.account, Instant::now(), |a| if extra { a.extra = false } else { a.open = a.open.saturating_sub(1) });
    }
}

impl Place {
    /// Gezählt wurde unter Vorbehalt; jetzt steht fest, wer es ist. → hat dieses Konto noch einen Platz?
    pub fn belongs_to(&mut self, account: &str) -> bool {
        if self.account == account {
            return true;
        }
        let Some(place) = self.of.clone().enter(account) else { return false };
        *self = place;
        true
    }

    /// Alle gewöhnlichen sind belegt: Hier geht nur noch Trennen.
    pub fn only_to_disconnect(&self) -> bool {
        self.extra
    }
}

impl Limits {
    fn with<T>(&self, account: &str, now: Instant, f: impl FnOnce(&mut Account) -> T) -> Option<T> {
        self.with_all(account, now, |a, _| f(a))
    }

    /// `f` bekommt auch, wie viele gewöhnliche Plätze alle zusammen belegen.
    fn with_all<T>(&self, account: &str, now: Instant, f: impl FnOnce(&mut Account, usize) -> T) -> Option<T> {
        let mut all = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        all.retain(|_, a| {
            let mut used = a.open > 0 || a.extra;
            for times in [&mut a.messages, &mut a.switches, &mut a.status, &mut a.disconnects] {
                times.retain(|t| now.saturating_duration_since(*t) < MINUTE);
                used |= !times.is_empty();
            }
            used
        });
        if !all.contains_key(account) && all.len() >= ACCOUNTS {
            return None;
        }
        let open = all.values().map(|a| a.open).sum();
        Some(f(all.entry(account.to_string()).or_default(), open))
    }

    pub fn enter(&self, account: &str) -> Option<Place> {
        let extra = self.with_all(account, Instant::now(), |a, open| {
            // eine bleibt immer frei, damit jemand trennen kann
            if a.open < CONNECTIONS && open < INSTANCES - 1 {
                a.open += 1;
                return Some(false);
            }
            (!std::mem::replace(&mut a.extra, true)).then_some(true)
        });
        extra.flatten().map(|extra| Place { of: self.clone(), account: account.to_string(), extra })
    }

    /// Jede Nachricht zählt, auch eine abgelehnte.
    pub fn message(&self, account: &str, kind: Kind, now: Instant) -> Pace {
        let free = self.with(account, now, |a| match kind {
            Kind::Status => take(&mut a.status, STATUS_PER_MINUTE, now),
            Kind::Disconnect => take(&mut a.disconnects, DISCONNECTS_PER_MINUTE, now),
            Kind::Other => take(&mut a.messages, PER_MINUTE, now),
        });
        match free {
            Some(true) => Pace::Now,
            _ if kind == Kind::Disconnect => Pace::Later,
            _ => Pace::No,
        }
    }

    pub fn switch(&self, account: &str, now: Instant) -> bool {
        self.with(account, now, |a| take(&mut a.switches, SWITCHES_PER_MINUTE, now)).unwrap_or(false)
    }
}

fn take(times: &mut Vec<Instant>, most: usize, now: Instant) -> bool {
    let free = times.len() < most;
    if free {
        times.push(now);
    }
    free
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn per_account_and_minute() {
        let l = Limits::default();
        let t = Instant::now();
        let now = |k, n: usize| (0..n).filter(|_| l.message("a", k, t) == Pace::Now).count();
        assert_eq!([now(Kind::Other, 50), now(Kind::Status, 500), now(Kind::Disconnect, 50)], [PER_MINUTE, STATUS_PER_MINUTE, DISCONNECTS_PER_MINUTE]);
        assert_eq!([Kind::Other, Kind::Status, Kind::Disconnect].map(|k| l.message("a", k, t)), [Pace::No, Pace::No, Pace::Later]);
        assert_eq!((0..50).filter(|_| l.switch("a", t)).count(), SWITCHES_PER_MINUTE);
        assert!(l.message("b", Kind::Other, t) == Pace::Now && l.switch("b", t), "ein anderes Konto");
        assert!(l.message("a", Kind::Other, t + MINUTE) == Pace::Now && l.switch("a", t + MINUTE));
    }

    #[test]
    fn places() {
        let l = Limits::default();
        let count = |v: &[Place]| (v.len(), v.iter().filter(|p| p.only_to_disconnect()).count());
        let mut mine: Vec<_> = (0..10).filter_map(|_| l.enter("a")).collect();
        assert_eq!(count(&mine), (CONNECTIONS + 1, 1));
        assert!(l.enter("b").is_some());
        mine.remove(0);
        assert!(!l.enter("a").unwrap().only_to_disconnect(), "wieder frei");
        mine.pop();
        assert!(l.enter("a").is_some());

        // wer es ist, stellt sich erst nach der ersten Nachricht heraus
        let mut unknown: Vec<_> = (0..10).filter_map(|_| l.enter("")).collect();
        assert!(unknown[0].belongs_to("a") && unknown[0].belongs_to("a"), "ihr vierter");
        assert!(unknown[1].belongs_to("a") && unknown[1].only_to_disconnect());
        assert!(!unknown[2].belongs_to("a"));
        assert!(!l.enter("").unwrap().only_to_disconnect(), "der Platz der Unbekannten ist wieder frei");
        drop((unknown, mine));
        assert!(l.0.lock().unwrap().values().all(|a| a.open == 0 && !a.extra));
    }

    #[test]
    fn one_connection_is_kept_free() {
        let l = Limits::default();
        let all: Vec<_> = (0..10).flat_map(|i| (0..CONNECTIONS).map(move |_| i)).filter_map(|i| l.enter(&format!("k{i}"))).collect();
        assert_eq!(all.iter().filter(|p| !p.only_to_disconnect()).count(), INSTANCES - 1);
        assert!(l.enter("neu").unwrap().only_to_disconnect());
    }

    #[test]
    fn many_accounts_do_not_fill_the_memory() {
        let l = Limits::default();
        let t = Instant::now();
        assert_eq!((0..1000).filter(|i| l.message(&i.to_string(), Kind::Other, t) == Pace::Now).count(), ACCOUNTS);
        assert_eq!(l.message("neu", Kind::Disconnect, t), Pace::Later);
        assert_eq!(l.message("neu", Kind::Other, t + MINUTE), Pace::Now);
    }
}
