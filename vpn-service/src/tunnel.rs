//! Der Tunnel: Ein Faden hält ihn so, wie er sein soll. Alle anderen sagen nur, was gewünscht ist, und lesen den Stand.

use crate::conf::{self, Conf, Host};
use crate::wire::Traffic;
use std::collections::{HashSet, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

const TICK: Duration = Duration::from_secs(2);
const TICK_CONNECTING: Duration = Duration::from_millis(500);
/// So lange darf ein Server unter einer Adresse schweigen, bevor die nächste drankommt
const SILENT: Duration = Duration::from_secs(10);
/// WireGuard erneuert den Handshake alle 2 Minuten und verwirft die Schlüssel nach 3
const STALE: Duration = Duration::from_secs(185);
const AGAIN: Duration = Duration::from_secs(5);
/// Wer schon eine Adresse kennt, wartet auf einen Namensserver nicht länger
const NAME: Duration = Duration::from_secs(3);
const MOST: usize = 8;
/// So lange wartet `connect` auf den ersten Handshake; versucht wird es danach weiter
pub const PATIENCE: Duration = Duration::from_secs(20);

/// Was Windows dafür tut. Nur der Faden des Tunnels ruft es auf, `resolve` auch ein eigener.
pub trait Net: Send + Sync + 'static {
    fn resolve(&self, name: &str) -> Vec<IpAddr>;
    /// Der Dienst beginnt: wegräumen, was von einem früheren Ende übrig ist
    fn begin(&self) {}
    /// Adapter, Adresse, Namensserver, Routen. Geht etwas davon nicht, ist danach nichts davon da.
    fn up(&self, c: &Conf, to: SocketAddr) -> Result<(), &'static str>;
    /// Der Server unter einer anderen Adresse, sonst bleibt alles
    fn turn(&self, c: &Conf, to: SocketAddr) -> Result<(), &'static str>;
    /// Regelmäßig: Hat sich das Netz des PCs geändert, den Weg zum Server anpassen
    fn tend(&self, to: IpAddr);
    fn traffic(&self) -> Option<Traffic>;
    fn down(&self);
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum State {
    #[default]
    Off,
    Connecting,
    Connected,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Seen {
    pub state: State,
    /// Woran es hängt, solange verbunden wird: `name`, `no_answer`, `driver`, `windows`
    pub waits: Option<&'static str>,
    pub sent: u64,
    pub received: u64,
    /// Zu welchem Wunsch dieser Stand gehört
    wish: u64,
}

#[derive(Default)]
struct Wish {
    conf: Option<Arc<Conf>>,
    n: u64,
    ended: bool,
    /// Was ein Name ergab, und zu welcher Frage
    found: Option<(u64, Vec<IpAddr>)>,
}

/// Was der Faden gerade hat
struct Now {
    conf: Option<Arc<Conf>>,
    up: bool,
    to: Option<SocketAddr>,
    since: Instant,
    handshake: (u64, Instant),
    /// Die laufende Frage nach dem Namen
    asked: Option<(u64, Instant)>,
    questions: u64,
    /// Die Adressen, die noch drankommen
    next: VecDeque<IpAddr>,
    /// Die bekannte war schon dran, während der Namensserver noch schweigt
    early: bool,
    /// Vorher geht es nicht weiter
    not_before: Instant,
    waits: Option<&'static str>,
}

impl Now {
    fn new(conf: Option<Arc<Conf>>, questions: u64, at: Instant) -> Now {
        Now {
            conf,
            up: false,
            to: None,
            since: at,
            handshake: (0, at),
            asked: None,
            questions,
            next: VecDeque::new(),
            early: false,
            not_before: at,
            waits: None,
        }
    }
    fn answers(&self, at: Instant) -> bool {
        self.up && self.handshake.0 != 0 && at.saturating_duration_since(self.handshake.1) < STALE
    }
}

/// Ein Name und die Adresse, unter der der Server zuletzt geantwortet hat
pub type Answered = (String, IpAddr);
pub type OnAnswered = Box<dyn Fn(&Answered) + Send + Sync>;

pub struct Tunnel<N> {
    net: Arc<N>,
    wish: Arc<(Mutex<Wish>, Condvar)>,
    seen: Mutex<Seen>,
    changed: Condvar,
    answered: Mutex<Option<Answered>>,
    on_answered: OnAnswered,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl<N: Net> Tunnel<N> {
    pub fn new(net: N, on_answered: OnAnswered) -> Self {
        Tunnel { net: Arc::new(net), wish: Arc::default(), seen: Mutex::default(), changed: Condvar::new(), answered: Mutex::default(), on_answered }
    }

    /// Was von früher bekannt ist
    pub fn recall(&self, a: Option<Answered>) {
        *lock(&self.answered) = a.filter(|(_, a)| conf::usable(a));
    }

    #[cfg(test)]
    pub fn net(&self) -> &N {
        &self.net
    }

    pub fn seen(&self) -> Seen {
        *lock(&self.seen)
    }

    /// Was gewünscht ist: ein Tunnel mit dieser Konfiguration, oder keiner. Dasselbe noch einmal ändert nichts. → die Nummer des Wunsches
    pub fn want(&self, c: Option<Arc<Conf>>) -> u64 {
        let mut w = lock(&self.wish.0);
        if w.conf != c {
            w.conf = c;
            w.n += 1;
            self.wish.1.notify_all();
        }
        w.n
    }

    /// Wartet, bis der Wunsch erfüllt ist. `ended`: Das Warten soll aufhören, der Wunsch bleibt.
    pub fn wait(&self, n: u64, most: Duration, ended: &dyn Fn() -> bool) -> Result<(), &'static str> {
        let until = Instant::now() + most;
        let mut s = lock(&self.seen);
        loop {
            if ended() {
                return Err("ended");
            }
            let wants = lock(&self.wish.0).conf.is_some();
            if s.wish >= n && (if wants { s.state == State::Connected } else { s.state == State::Off }) {
                return Ok(());
            }
            // daran ändert Warten nichts; versucht wird es trotzdem weiter
            if let Some(w @ ("driver" | "windows")) = s.waits.filter(|_| wants && s.wish >= n) {
                return Err(w);
            }
            let left = until.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(if s.wish >= n { s.waits.unwrap_or("no_answer") } else { "no_answer" });
            }
            s = self.changed.wait_timeout(s, left.min(Duration::from_millis(200))).unwrap_or_else(PoisonError::into_inner).0;
        }
    }

    pub fn end(&self) {
        lock(&self.wish.0).ended = true;
        self.wish.1.notify_all();
    }

    /// Hält den Tunnel, bis `end`. Danach ist er weg.
    pub fn run(&self) {
        self.net.begin();
        let mut now = Now::new(None, 0, Instant::now());
        loop {
            let (conf, n, ended, found) = {
                let mut w = lock(&self.wish.0);
                (w.conf.clone(), w.n, w.ended, w.found.take())
            };
            if ended {
                break;
            }
            self.step(&mut now, conf, found, Instant::now());
            self.tell(&now, n);
            let w = lock(&self.wish.0);
            if w.n == n && !w.ended && w.found.is_none() {
                // wer nichts hält und nichts will, muss auch nicht nachsehen
                if now.conf.is_none() {
                    drop(self.wish.1.wait(w));
                } else {
                    let tick = if now.answers(Instant::now()) { TICK } else { TICK_CONNECTING };
                    drop(self.wish.1.wait_timeout(w, tick));
                }
            }
        }
        if now.up {
            self.net.down();
        }
        (now.conf, now.up) = (None, false);
        self.tell(&now, u64::MAX);
    }

    fn tell(&self, now: &Now, n: u64) {
        let t = if now.up { self.net.traffic().unwrap_or_default() } else { Traffic::default() };
        let state = match &now.conf {
            None => State::Off,
            Some(_) if now.answers(Instant::now()) => State::Connected,
            Some(_) => State::Connecting,
        };
        let waits = if state == State::Connecting { now.waits } else { None };
        *lock(&self.seen) = Seen { state, waits, sent: t.sent, received: t.received, wish: n };
        self.changed.notify_all();
    }

    fn step(&self, now: &mut Now, conf: Option<Arc<Conf>>, found: Option<(u64, Vec<IpAddr>)>, at: Instant) {
        if conf != now.conf {
            if now.up {
                self.net.down();
            }
            *now = Now::new(conf, now.questions, at);
        }
        let Some(c) = now.conf.clone() else { return };
        if let Some((n, all)) = found {
            self.found(now, &c, n, all, at);
        }
        if now.up {
            self.look(now, &c, at);
        }
        if now.answers(at) || at < now.not_before || (now.up && at.saturating_duration_since(now.since) < SILENT) {
            return;
        }
        if now.up {
            now.waits = Some("no_answer");
        }
        let Some(to) = self.choose(now, &c, at) else { return };
        now.since = at;
        if now.up && now.to == Some(to) {
            return; // es gibt nur diese eine
        }
        match if now.up { self.net.turn(&c, to) } else { self.net.up(&c, to) } {
            Ok(()) => (now.up, now.to) = (true, Some(to)),
            Err(why) => {
                if now.up {
                    self.net.down();
                }
                (now.up, now.to, now.waits, now.not_before) = (false, None, Some(why), at + AGAIN);
            }
        }
    }

    /// Hat der Server geantwortet?
    fn look(&self, now: &mut Now, c: &Conf, at: Instant) {
        let Some(to) = now.to else { return };
        self.net.tend(to.ip());
        let handshake = self.net.traffic().map_or(0, |t| t.handshake);
        if handshake == 0 || handshake == now.handshake.0 {
            return;
        }
        now.handshake = (handshake, at);
        now.waits = None;
        now.next.clear();
        if let Host::Name(name) = &c.endpoint.0 {
            let good = (name.clone(), to.ip());
            let mut a = lock(&self.answered);
            if a.as_ref() != Some(&good) {
                (self.on_answered)(&good);
                *a = Some(good);
            }
        }
    }

    fn good(&self, name: &str) -> Option<IpAddr> {
        lock(&self.answered).as_ref().filter(|(n, _)| n == name).map(|(_, a)| *a)
    }

    /// Die nächste Adresse, unter der es versucht wird. None: erst muss der Namensserver antworten.
    fn choose(&self, now: &mut Now, c: &Conf, at: Instant) -> Option<SocketAddr> {
        let (host, port) = &c.endpoint;
        let name = match host {
            Host::Ip(ip) => return Some(SocketAddr::new(*ip, *port)),
            Host::Name(n) => n,
        };
        let next = now.next.pop_front().or_else(|| {
            let Some((_, since)) = now.asked else {
                self.ask(now, name, at);
                return None;
            };
            let early = !now.early && at.saturating_duration_since(since) >= NAME;
            let good = self.good(name).filter(|_| early);
            now.early |= good.is_some();
            good
        });
        next.map(|a| SocketAddr::new(a, *port))
    }

    /// Der Namensserver hat geantwortet. Zuerst kommt dran, was er jetzt nennt, dann die Adresse, unter der der Server zuletzt
    /// geantwortet hat, dann die übrigen. Ein fremdes Netz kann jede nennen: Gemerkt wird nur eine, unter der er geantwortet hat.
    fn found(&self, now: &mut Now, c: &Conf, n: u64, all: Vec<IpAddr>, at: Instant) {
        let Host::Name(name) = &c.endpoint.0 else { return };
        if now.asked.is_none_or(|(asked, _)| asked != n) {
            return;
        }
        now.asked = None;
        let said: Vec<IpAddr> = all.into_iter().filter(conf::usable).take(MOST).collect();
        let good = self.good(name).filter(|_| !std::mem::take(&mut now.early));
        let mut once = HashSet::new();
        now.next = said.first().copied().into_iter().chain(good).chain(said.iter().copied()).filter(|a| once.insert(*a)).collect();
        if now.next.is_empty() {
            now.waits = Some("name");
            now.not_before = at + AGAIN;
            // Steht der Adapter noch, fragt Windows vielleicht den Namensserver hinter dem Tunnel, der nicht mehr geht
            if now.up && !now.answers(at) {
                self.net.down();
                (now.up, now.to) = (false, None);
            }
        }
    }

    /// In einem eigenen Faden: Windows braucht für einen Namen manchmal lange, und Trennen soll sofort gehen.
    fn ask(&self, now: &mut Now, name: &str, at: Instant) {
        now.questions += 1;
        now.asked = Some((now.questions, at));
        let (n, net, wish, name) = (now.questions, self.net.clone(), self.wish.clone(), name.to_string());
        let started = std::thread::Builder::new().spawn(move || {
            let all = net.resolve(&name);
            lock(&wish.0).found = Some((n, all));
            wish.1.notify_all();
        });
        if started.is_err() {
            lock(&self.wish.0).found = Some((n, Vec::new())); // wie ohne Antwort: gleich noch einmal
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};

    const NAMED: &str = "vpn.example.com";

    /// Ein Netz zum Nachstellen: welche Adressen ein Name hat, unter welcher der Server antwortet.
    #[derive(Default)]
    struct Fake {
        names: Mutex<Vec<IpAddr>>,
        at: Mutex<Option<IpAddr>>,
        to: Mutex<Option<IpAddr>>,
        fails: Mutex<Option<&'static str>>,
        hangs: AtomicBool,
        log: Mutex<Vec<String>>,
        clock: Mutex<u64>,
    }
    impl Fake {
        fn said(&self) -> Vec<String> {
            std::mem::take(&mut lock(&self.log))
        }
        fn note(&self, s: String) {
            lock(&self.log).push(s);
        }
    }
    impl Net for Fake {
        fn resolve(&self, _: &str) -> Vec<IpAddr> {
            while self.hangs.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(5));
            }
            lock(&self.names).clone()
        }
        fn up(&self, _: &Conf, to: SocketAddr) -> Result<(), &'static str> {
            self.note(format!("up {to}"));
            lock(&self.fails).map_or(Ok(()), Err)?;
            *lock(&self.to) = Some(to.ip());
            Ok(())
        }
        fn turn(&self, _: &Conf, to: SocketAddr) -> Result<(), &'static str> {
            self.note(format!("turn {to}"));
            *lock(&self.to) = Some(to.ip());
            Ok(())
        }
        fn tend(&self, _: IpAddr) {}
        fn traffic(&self) -> Option<Traffic> {
            let to = *lock(&self.to);
            let answers = to.is_some() && *lock(&self.at) == to;
            Some(Traffic { handshake: if answers { *lock(&self.clock) } else { 0 }, sent: 1, received: 2 })
        }
        fn down(&self) {
            self.note("down".into());
            *lock(&self.to) = None;
        }
    }

    fn conf(endpoint: &str) -> Arc<Conf> {
        let k = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
        let t = format!("[Interface]\nPrivateKey = {k}\nAddress = 10.8.0.2/32\n[Peer]\nPublicKey = {k}\nAllowedIPs = 0.0.0.0/0\nEndpoint = {endpoint}:51820\n");
        Arc::new(conf::parse(&t).unwrap())
    }
    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    /// Der Faden, Schritt für Schritt und mit eigener Zeit
    struct T {
        t: Tunnel<Fake>,
        now: Now,
        at: Instant,
        kept: Arc<Mutex<Vec<(String, IpAddr)>>>,
    }
    impl T {
        fn new(answered: Option<&str>) -> T {
            let kept = Arc::new(Mutex::new(Vec::new()));
            let k = kept.clone();
            let net = Fake { clock: Mutex::new(1), ..Fake::default() };
            let at = Instant::now();
            let t = Tunnel::new(net, Box::new(move |a| lock(&k).push(a.clone())));
            t.recall(answered.map(|a| (NAMED.to_string(), ip(a))));
            T { t, now: Now::new(None, 0, at), at, kept }
        }
        fn names(&self, all: &[&str]) {
            *lock(&self.t.net.names) = all.iter().map(|a| ip(a)).collect();
        }
        /// Nach `s` Sekunden der nächste Schritt; eine Antwort des Namensservers ist dann da, außer er hängt.
        fn step(&mut self, c: &Option<Arc<Conf>>, s: u64) -> Vec<String> {
            self.at += Duration::from_secs(s);
            let mut found = None;
            while self.now.asked.is_some() && found.is_none() && !self.t.net.hangs.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(1));
                found = lock(&self.t.wish.0).found.take();
            }
            self.t.step(&mut self.now, c.clone(), found, self.at);
            self.t.net.said()
        }
        fn asks(&self) -> bool {
            self.now.asked.is_some()
        }
    }

    #[test]
    fn up_answered_and_down() {
        let mut t = T::new(None);
        let c = Some(conf("192.0.2.1"));
        *lock(&t.t.net.at) = Some(ip("192.0.2.1"));
        assert_eq!(t.step(&c, 0), ["up 192.0.2.1:51820"]);
        assert!(!t.now.answers(t.at));
        assert!(t.step(&c, 1).is_empty());
        assert!(t.now.answers(t.at));
        // solange der Handshake sich erneuert, bleibt alles
        for _ in 0..5 {
            *lock(&t.t.net.clock) += 1;
            assert!(t.step(&c, 120).is_empty());
            assert!(t.now.answers(t.at));
        }
        // er bleibt aus: nicht mehr verbunden, aber der Adapter steht noch
        assert!(t.step(&c, 186).is_empty());
        assert_eq!((t.now.answers(t.at), t.now.up, t.now.waits), (false, true, Some("no_answer")));
        *lock(&t.t.net.clock) += 1;
        t.step(&c, 5);
        assert_eq!((t.now.answers(t.at), t.now.waits), (true, None));
        assert_eq!(t.step(&None, 1), ["down"]);
        assert!(t.step(&None, 1).is_empty());
    }

    #[test]
    fn a_new_configuration_takes_its_place() {
        let mut t = T::new(None);
        t.step(&Some(conf("192.0.2.1")), 0);
        assert_eq!(t.step(&Some(conf("192.0.2.2")), 1), ["down", "up 192.0.2.2:51820"]);
    }

    #[test]
    fn one_address_after_the_other_and_the_one_that_answered_is_kept() {
        let mut t = T::new(Some("192.0.2.9"));
        t.names(&["127.0.0.1", "192.0.2.1", "192.0.2.2"]);
        *lock(&t.t.net.at) = Some(ip("192.0.2.2"));
        let c = Some(conf(NAMED));
        assert!(t.step(&c, 0).is_empty() && t.asks());
        assert_eq!(t.step(&c, 1), ["up 192.0.2.1:51820"], "dieser PC selbst ist kein Server");
        assert!(t.step(&c, 9).is_empty());
        assert_eq!(t.step(&c, 1), ["turn 192.0.2.9:51820"]);
        assert_eq!(t.step(&c, 10), ["turn 192.0.2.2:51820"]);
        t.step(&c, 1);
        assert!(t.now.answers(t.at));
        assert_eq!(*lock(&t.kept), [(NAMED.to_string(), ip("192.0.2.2"))]);
        // alle schweigen: wieder von vorn, mit einer neuen Frage
        *lock(&t.t.net.at) = None;
        assert!(t.step(&c, 190).is_empty() && t.asks());
        assert_eq!(t.step(&c, 1), ["turn 192.0.2.1:51820"]);
    }

    #[test]
    fn without_a_name_server_the_known_address() {
        let mut t = T::new(Some("192.0.2.9"));
        t.t.net.hangs.store(true, Ordering::SeqCst);
        let c = Some(conf(NAMED));
        assert!(t.step(&c, 0).is_empty());
        assert!(t.step(&c, 2).is_empty());
        assert_eq!(t.step(&c, 1), ["up 192.0.2.9:51820"]);
        // zu einem anderen Namen gehört sie nicht
        let other = Some(conf("other.example.com"));
        assert_eq!(t.step(&other, 1), ["down"]);
        assert!(t.step(&other, 10).is_empty() && !t.now.up);
        t.t.net.hangs.store(false, Ordering::SeqCst);
    }

    #[test]
    fn what_does_not_work_is_said_and_tried_again() {
        let mut t = T::new(None);
        let c = Some(conf(NAMED));
        t.step(&c, 0);
        t.step(&c, 1);
        assert_eq!((t.now.waits, t.asks()), (Some("name"), false));
        t.step(&c, 4);
        assert!(!t.asks());
        t.names(&["192.0.2.1"]);
        *lock(&t.t.net.fails) = Some("driver");
        t.step(&c, 1);
        assert!(t.asks());
        assert_eq!(t.step(&c, 1), ["up 192.0.2.1:51820"]);
        assert_eq!((t.now.waits, t.now.up), (Some("driver"), false));
        *lock(&t.t.net.fails) = None;
        t.step(&c, 5);
        assert_eq!(t.step(&c, 1), ["up 192.0.2.1:51820"]);
    }

    #[test]
    fn a_name_that_is_gone_takes_the_adapter_down() {
        let mut t = T::new(None);
        t.names(&["192.0.2.1"]);
        let c = Some(conf(NAMED));
        t.step(&c, 0);
        t.step(&c, 1);
        t.names(&[]);
        assert!(t.step(&c, 10).is_empty() && t.asks());
        assert_eq!(t.step(&c, 1), ["down"]);
        assert_eq!(t.now.waits, Some("name"));
    }

    #[test]
    fn connect_waits_and_disconnect_does_not() {
        let t = Arc::new(T::new(None).t);
        let r = t.clone();
        let run = std::thread::spawn(move || r.run());
        let soon = Duration::from_secs(5);
        // der Namensserver hängt: Trennen geht trotzdem sofort
        t.net.hangs.store(true, Ordering::SeqCst);
        let n = t.want(Some(conf(NAMED)));
        assert_eq!(t.wait(n, Duration::from_millis(300), &|| false), Err("no_answer"));
        assert_eq!(t.seen().state, State::Connecting);
        assert_eq!(t.wait(n, soon, &|| true), Err("ended"));
        let began = Instant::now();
        let n = t.want(None);
        assert_eq!(t.wait(n, soon, &|| false), Ok(()));
        assert!(began.elapsed() < Duration::from_secs(1));
        t.net.hangs.store(false, Ordering::SeqCst);

        *lock(&t.net.at) = Some(ip("192.0.2.1"));
        let n = t.want(Some(conf("192.0.2.1")));
        assert_eq!(t.wait(n, soon, &|| false), Ok(()));
        assert_eq!((t.seen().state, t.seen().sent, t.seen().received), (State::Connected, 1, 2));
        assert_eq!(t.want(Some(conf("192.0.2.1"))), n, "dasselbe ist kein neuer Wunsch");
        *lock(&t.net.fails) = Some("driver");
        let n = t.want(Some(conf("192.0.2.3")));
        assert_eq!(t.wait(n, soon, &|| false), Err("driver"));
        *lock(&t.net.fails) = None;
        let n = t.want(Some(conf("192.0.2.1")));
        assert_eq!(t.wait(n, soon, &|| false), Ok(()));
        t.net.said();
        t.end();
        run.join().unwrap();
        assert_eq!(t.net.said(), ["down"]);
        assert_eq!(t.seen().state, State::Off);
    }
}
