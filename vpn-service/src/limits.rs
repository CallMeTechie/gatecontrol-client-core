//! Obergrenzen je Konto, damit niemand die anderen aussperrt.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

pub const CONNECTIONS: usize = 4;
pub const PER_MINUTE: usize = 30;
pub const SWITCHES_PER_MINUTE: usize = 10;
const ACCOUNTS: usize = 64;
const MINUTE: Duration = Duration::from_secs(60);

#[derive(Default)]
struct Account {
    open: usize,
    messages: Vec<Instant>,
    switches: Vec<Instant>,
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

impl Limits {
    fn with<T>(&self, account: &str, now: Instant, f: impl FnOnce(&mut Account) -> T) -> Option<T> {
        let mut all = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        all.retain(|_, a| {
            a.messages.retain(|t| now.saturating_duration_since(*t) < MINUTE);
            a.switches.retain(|t| now.saturating_duration_since(*t) < MINUTE);
            a.open > 0 || !a.messages.is_empty() || !a.switches.is_empty()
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
    pub fn message(&self, account: &str, now: Instant) -> bool {
        self.with(account, now, |a| take(&mut a.messages, PER_MINUTE, now)).unwrap_or(false)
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
        assert_eq!((0..50).filter(|_| l.message("a", t)).count(), PER_MINUTE);
        assert_eq!((0..50).filter(|_| l.switch("a", t)).count(), SWITCHES_PER_MINUTE);
        assert!(l.message("b", t) && l.switch("b", t), "ein anderes Konto");
        assert!(l.message("a", t + MINUTE) && l.switch("a", t + MINUTE));
    }

    #[test]
    fn places() {
        let l = Limits::default();
        let mut mine: Vec<_> = (0..10).filter_map(|_| l.enter("a")).collect();
        assert_eq!(mine.len(), CONNECTIONS);
        assert!(l.enter("b").is_some());
        mine.pop();
        assert!(l.enter("a").is_some(), "wieder frei");
        drop(mine);
        assert_eq!(l.0.lock().unwrap().values().map(|a| a.open).sum::<usize>(), 0);
    }

    #[test]
    fn many_accounts_do_not_fill_the_memory() {
        let l = Limits::default();
        let t = Instant::now();
        assert_eq!((0..1000).filter(|i| l.message(&i.to_string(), t)).count(), ACCOUNTS);
        assert!(l.message("neu", t + MINUTE));
    }
}
