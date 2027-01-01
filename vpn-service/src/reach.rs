//! Wie der Dienst seinen Server erreicht, solange die Sperre steht: nur unter einer Adresse, die die Sperre vorher durchlässt.
//! Der Faden des Tunnels setzt die Filter; wer fragen will, meldet die Adresse an und wartet, bis sie gilt.

use crate::conf;
use crate::tunnel::{Answered, OnAnswered};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

/// So lange wartet eine Frage darauf, dass ihre Adresse erlaubt ist
const OPENS: Duration = Duration::from_secs(5);
const MOST: usize = 3;

#[derive(Default)]
struct Inner {
    /// Steht die Sperre, und was lässt sie durch? Das sagt der Faden des Tunnels.
    shut: Option<Vec<SocketAddr>>,
    /// Was sie durchlassen soll
    asked: Vec<SocketAddr>,
    known: Option<Answered>,
    bell: Option<Arc<dyn Fn() + Send + Sync>>,
}

#[derive(Default)]
pub struct Reach {
    inner: Mutex<Inner>,
    changed: Condvar,
    keep: Mutex<Option<OnAnswered>>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Reach {
    /// `bell` weckt den Faden des Tunnels.
    pub(crate) fn listen(&self, bell: Arc<dyn Fn() + Send + Sync>) {
        lock(&self.inner).bell = Some(bell);
    }
    /// `keep` merkt sich die Adresse, unter der der Server geantwortet hat.
    pub fn keeps(&self, known: Option<Answered>, keep: OnAnswered) {
        lock(&self.inner).known = known.filter(|(_, a)| conf::usable(a));
        *lock(&self.keep) = Some(keep);
    }
    pub(crate) fn servers(&self) -> Vec<SocketAddr> {
        lock(&self.inner).asked.clone()
    }
    /// Der Faden des Tunnels: So steht es jetzt.
    pub(crate) fn is(&self, shut: Option<Vec<SocketAddr>>) {
        let mut i = lock(&self.inner);
        if i.shut != shut {
            i.shut = shut;
            self.changed.notify_all();
        }
    }

    /// Meldet `to` an und wartet, bis die Sperre es durchlässt oder nicht mehr steht.
    fn open(&self, to: SocketAddr) -> bool {
        let until = Instant::now() + OPENS;
        let mut i = lock(&self.inner);
        if i.asked != [to] {
            i.asked = vec![to];
            let bell = i.bell.clone();
            drop(i);
            bell.inspect(|b| b());
            i = lock(&self.inner);
        }
        loop {
            if i.shut.as_ref().is_none_or(|open| open.contains(&to)) {
                return true;
            }
            let left = until.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return false;
            }
            i = self.changed.wait_timeout(i, left).unwrap_or_else(PoisonError::into_inner).0;
        }
    }

    /// Der Server hat unter dieser Adresse geantwortet, mit gültigem Zertifikat.
    pub fn answered(&self, host: &str, at: IpAddr) {
        let now = (host.to_string(), at);
        if !conf::usable(&at) || lock(&self.inner).known.as_ref() == Some(&now) {
            return;
        }
        if let Some(k) = lock(&self.keep).as_ref() {
            k(&now);
        }
        lock(&self.inner).known = Some(now);
    }

    /// Fragt mit `go`. Ohne Sperre sucht Windows die Adresse selbst (None). Mit ihr zuerst die bekannte, dann, was `resolve` findet;
    /// weiter geht es nur, solange `again` es für sinnvoll hält.
    pub fn ask<T, E>(
        &self,
        host: &str,
        port: u16,
        resolve: &dyn Fn(&str) -> Vec<IpAddr>,
        go: &dyn Fn(Option<IpAddr>) -> Result<T, E>,
        again: &dyn Fn(&E) -> bool,
    ) -> Result<T, E> {
        if lock(&self.inner).shut.is_none() {
            return go(None);
        }
        if let Ok(ip) = host.trim_matches(['[', ']']).parse() {
            self.open(SocketAddr::new(ip, port));
            return go(None);
        }
        let known = lock(&self.inner).known.as_ref().filter(|(h, _)| h == host).map(|(_, a)| *a);
        let mut last = None;
        if let Some(a) = known.filter(|a| self.open(SocketAddr::new(*a, port))) {
            match go(Some(a)) {
                Err(e) if again(&e) => last = Some(e),
                r => return r,
            }
        }
        for a in resolve(host).into_iter().filter(|a| conf::usable(a) && Some(*a) != known).take(MOST) {
            if !self.open(SocketAddr::new(a, port)) {
                continue;
            }
            match go(Some(a)) {
                Err(e) if again(&e) => last = Some(e),
                r => return r,
            }
        }
        last.map_or_else(|| go(None), Err)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOST: &str = "gc.example.com";

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }
    /// Die Sperre lässt durch, was angemeldet ist, wie der Faden des Tunnels es täte.
    fn shut(known: Option<&str>) -> (Arc<Reach>, Arc<Mutex<Vec<Answered>>>) {
        let r = Arc::new(Reach::default());
        let kept = Arc::new(Mutex::new(Vec::new()));
        let (k, w) = (kept.clone(), Arc::downgrade(&r));
        r.keeps(known.map(|a| (HOST.into(), ip(a))), Box::new(move |a| lock(&k).push(a.clone())));
        r.listen(Arc::new(move || {
            let r = w.upgrade().unwrap();
            r.is(Some(r.servers()));
        }));
        r.is(Some(Vec::new()));
        (r, kept)
    }
    /// Fragt; der Server ist nur unter `at` da. → das Ergebnis und was versucht wurde
    fn ask(r: &Reach, names: &[&str], at: &str) -> (Result<(), bool>, Vec<Option<String>>) {
        let tried = Mutex::new(Vec::new());
        let go = |a: Option<IpAddr>| {
            lock(&tried).push(a.map(|a| a.to_string()));
            match a {
                Some(a) => assert!(r.inner.lock().unwrap().shut.as_ref().is_none_or(|o| o.contains(&SocketAddr::new(a, 443))), "erst erlauben, dann fragen"),
                None => return Err(true),
            }
            if a == at.parse().ok() {
                Ok(())
            } else {
                Err(at != "certificate")
            }
        };
        let done = r.ask(HOST, 443, &|_| names.iter().map(|a| ip(a)).collect(), &go, &|e| *e);
        (done, tried.into_inner().unwrap())
    }
    fn some(all: &[&str]) -> Vec<Option<String>> {
        all.iter().map(|a| Some(a.to_string())).collect()
    }

    #[test]
    fn without_a_block_windows_finds_the_way() {
        let (r, _) = shut(Some("192.0.2.1"));
        r.is(None);
        assert_eq!(ask(&r, &[], "192.0.2.1"), (Err(true), vec![None]));
        assert!(r.servers().is_empty());
    }

    #[test]
    fn the_known_address_first_and_then_what_the_name_says() {
        let (r, _) = shut(Some("192.0.2.1"));
        assert_eq!(ask(&r, &[], "192.0.2.1"), (Ok(()), some(&["192.0.2.1"])));
        // der Server ist umgezogen
        assert_eq!(ask(&r, &["127.0.0.1", "192.0.2.1", "192.0.2.2"], "192.0.2.2"), (Ok(()), some(&["192.0.2.1", "192.0.2.2"])));
        assert_eq!(r.servers(), ["192.0.2.2:443".parse().unwrap()], "offen ist nur die letzte");
        // ein falsches Zertifikat: keine weitere Adresse
        let (r, _) = shut(None);
        assert_eq!(ask(&r, &["192.0.2.3", "192.0.2.4"], "certificate"), (Err(false), some(&["192.0.2.3"])));
        assert_eq!(ask(&r, &["192.0.2.3", "192.0.2.4", "192.0.2.5", "192.0.2.6"], "192.0.2.6").1.len(), MOST);
    }

    #[test]
    fn keeps_where_it_answered() {
        let (r, kept) = shut(None);
        r.answered(HOST, ip("192.0.2.7"));
        r.answered(HOST, ip("192.0.2.7"));
        r.answered(HOST, ip("127.0.0.1"));
        assert_eq!(*lock(&kept), [(HOST.to_string(), ip("192.0.2.7"))]);
        assert_eq!(ask(&r, &[], "192.0.2.7"), (Ok(()), some(&["192.0.2.7"])));
    }
}
