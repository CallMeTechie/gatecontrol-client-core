//! Obergrenzen je Konto, damit niemand die anderen aussperrt.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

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
pub struct Place(Limits, String);

impl Drop for Place {
    fn drop(&mut self) {
        self.0.with(&self.1, Instant::now(), |a| a.open = a.open.saturating_sub(1));
    }
}

impl Place {
    /// Gezählt wurde unter Vorbehalt; jetzt steht fest, wer es ist. → hat dieses Konto noch einen Platz?
    pub fn belongs_to(&mut self, account: &str) -> bool {
        if self.1 == account {
            return true;
        }
        let Some(place) = self.0.clone().enter(account) else { return false };
        *self = place;
        true
    }
}

impl Limits {
    fn with<T>(&self, account: &str, now: Instant, f: impl FnOnce(&mut Account) -> T) -> Option<T> {
        let mut all = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        all.retain(|_, a| {
            let mut used = a.open > 0;
            for times in [&mut a.messages, &mut a.switches, &mut a.status, &mut a.disconnects] {
                times.retain(|t| now.saturating_duration_since(*t) < MINUTE);
                used |= !times.is_empty();
            }
            used
        });
        if !all.contains_key(account) && all.len() >= ACCOUNTS {
            return None;
        }
        Some(f(all.entry(account.to_string()).or_default()))
    }

    pub fn enter(&self, account: &str) -> Option<Place> {
        let free = self.with(account, Instant::now(), |a| {
            let free = a.open < CONNECTIONS;
            a.open += usize::from(free);
            free
        });
        free.unwrap_or(false).then(|| Place(self.clone(), account.to_string()))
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
        let mut mine: Vec<_> = (0..10).filter_map(|_| l.enter("a")).collect();
        assert_eq!(mine.len(), CONNECTIONS);
        assert!(l.enter("b").is_some());
        mine.pop();
        assert!(l.enter("a").is_some(), "wieder frei");

        // wer es ist, stellt sich erst nach der ersten Nachricht heraus
        let mut unknown: Vec<_> = (0..CONNECTIONS).filter_map(|_| l.enter("")).collect();
        assert!(l.enter("").is_none());
        assert!(unknown[0].belongs_to("a") && unknown[0].belongs_to("a"), "ihr vierter");
        assert!(!unknown[1].belongs_to("a"), "kein fünfter");
        assert!(l.enter("").is_some(), "der Platz der Unbekannten ist wieder frei");
        drop(unknown);
        drop(mine);
        assert_eq!(l.0.lock().unwrap().values().map(|a| a.open).sum::<usize>(), 0);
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
