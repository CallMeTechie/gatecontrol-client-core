//! Obergrenze für ändernde Aufträge, je Konto, damit niemand die anderen aussperrt.

use std::collections::HashMap;
use std::time::{Duration, Instant};

pub const PER_MINUTE: usize = 30;
const ACCOUNTS: usize = 64;

#[derive(Default)]
pub struct Limit(HashMap<String, Vec<Instant>>);

impl Limit {
    pub fn allow(&mut self, account: &str, now: Instant) -> bool {
        self.0.retain(|_, times| {
            times.retain(|t| now.duration_since(*t) < Duration::from_secs(60));
            !times.is_empty()
        });
        if !self.0.contains_key(account) && self.0.len() >= ACCOUNTS {
            return false;
        }
        let times = self.0.entry(account.to_string()).or_default();
        if times.len() >= PER_MINUTE {
            return false;
        }
        times.push(now);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn per_account_and_minute() {
        let mut l = Limit::default();
        let t = Instant::now();
        for _ in 0..PER_MINUTE {
            assert!(l.allow("a", t));
        }
        assert!(!l.allow("a", t));
        assert!(l.allow("b", t), "somebody else");
        assert!(l.allow("a", t + Duration::from_secs(61)));
    }
}
