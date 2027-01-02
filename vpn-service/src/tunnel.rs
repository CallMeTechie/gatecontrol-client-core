//! Der Tunnel: Ein Faden hält ihn so, wie er sein soll. Alle anderen sagen nur, was gewünscht ist, und lesen den Stand.

use crate::block::Block;
use crate::conf::{self, Conf, Host};
use crate::reach::Reach;
use crate::store::Leads;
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
    /// `shut`: Die Sperre steht, die Namensabfrage von Windows kommt dann nicht hinaus
    fn resolve(&self, name: &str, shut: bool) -> Vec<IpAddr>;
    /// Wer führt das VPN? Gefragt, solange es nicht der Dienst ist. Mit `Service` gehört ihm die Sperrdatei, bis `hand_back`.
    /// None: nicht festzustellen, oder gerade wechselt es. Dann bleibt alles, wie es ist.
    fn lead(&self) -> Option<Leads> {
        Some(Leads::Service)
    }
    /// Steht ein Tunnel der App? Eine ältere kennt die Absprache nicht.
    fn rival(&self) -> bool {
        false
    }
    /// Die App führt jetzt. Vorher ist alles vom Dienst abgebaut. false: Es ließ sich nicht festhalten, der Dienst führt weiter.
    fn hand_back(&self) -> bool {
        true
    }
    /// Der Dienst führt jetzt: wegräumen, was von einem früheren Ende übrig ist
    fn begin(&self) {}
    /// Zum ersten Mal gefragt, seit der PC hochgefahren ist? Ein Absturz oder ein Update des Dienstes ist kein Hochfahren.
    fn booted(&self) -> bool {
        false
    }
    /// Adapter, Adresse, Namensserver, Routen. Geht etwas davon nicht, ist danach nichts davon da.
    fn up(&self, c: &Conf, to: SocketAddr) -> Result<(), &'static str>;
    /// Der Server unter einer anderen Adresse, sonst bleibt alles
    fn turn(&self, c: &Conf, to: SocketAddr) -> Result<(), &'static str>;
    /// Regelmäßig: Hat sich das Netz des PCs geändert, den Weg zum Server anpassen
    fn tend(&self, to: IpAddr);
    /// Der Tunnel steht: auch zu diesen Namen geht es hindurch. Das Auflösen hält nichts auf.
    fn names(&self, _: Vec<String>) {}
    fn traffic(&self) -> Option<Traffic>;
    fn down(&self);
    /// Die Kennung des Adapters, solange es ihn gibt
    fn luid(&self) -> Option<u64>;
    /// Die Netze, in denen der PC selbst steckt
    fn own(&self) -> Vec<conf::Net>;
    /// Steht eine Sperre von früher? None: nicht festzustellen
    fn blocked(&self) -> Option<bool> {
        Some(false)
    }
    /// Die Sperre setzen, ersetzen oder aufheben, ohne Lücke. Scheitert es, bleibt, was war.
    fn block(&self, b: Option<&Block>) -> Result<(), &'static str>;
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
    /// Die Sperre steht. None: Es ist noch nicht bekannt.
    pub blocked: Option<bool>,
    /// Windows hat die letzte Änderung an der Sperre abgelehnt
    pub block_fails: bool,
    /// Der Dienst führt das VPN. None: noch nicht bekannt.
    pub leads: Option<bool>,
    /// Zu welchem Wunsch dieser Stand gehört
    wish: u64,
}

/// Was der Faden von der Sperre weiß. Sie übersteht ihn: Was vorher war, sagt beim Start nur Windows.
#[derive(Default)]
struct Shut {
    wanted: bool,
    /// Weder gewünscht noch festzustellen: nichts anfassen
    unknown: bool,
    is: Option<Option<Block>>,
    fails: bool,
    /// Der Dienst führt, und darf überhaupt schalten. None: noch nicht bekannt.
    led: Option<bool>,
    /// Das Abgeben gelang noch nicht
    again: bool,
}

#[derive(Default)]
struct Wish {
    conf: Option<Arc<Conf>>,
    /// None: Was gilt, ist nicht bekannt. Dann bleibt eine Sperre, wie sie ist.
    block: Option<bool>,
    suspended: bool,
    n: u64,
    ended: bool,
    /// Der Dienst soll das VPN an die App abgeben
    yields: bool,
    /// Gleich nachsehen: Die Sperre soll eine andere Adresse durchlassen, oder der Dienst soll führen
    rung: bool,
    /// Was ein Name ergab, und zu welcher Frage
    found: Option<(u64, Vec<IpAddr>)>,
}

impl Wish {
    fn shut(&self) -> Option<bool> {
        if self.suspended {
            Some(false)
        } else {
            self.block
        }
    }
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

/// Was der Dienst sich merken soll
pub enum News<'a> {
    Answered(&'a Answered),
    /// Das Verbinden ist wieder einmal gelungen: Eine ausgesetzte Sperre gilt wieder
    Resumed,
    /// Die App führt jetzt. Gibt sie das VPN dem Dienst noch einmal, gilt sofort wieder, was vorgeschrieben ist; ob sonst verbunden
    /// wird, sagt sie dann
    Yielded,
}
/// Das Zweite ist `want`: was von jetzt an gewünscht ist
pub type OnNews = Box<dyn Fn(News, &dyn Fn(Option<Arc<Conf>>, Option<bool>)) + Send + Sync>;

pub struct Tunnel<N> {
    net: Arc<N>,
    wish: Arc<(Mutex<Wish>, Condvar)>,
    seen: Mutex<Seen>,
    changed: Condvar,
    answered: Mutex<Option<Answered>>,
    on_news: OnNews,
    reach: Arc<Reach>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl<N: Net> Tunnel<N> {
    pub fn new(net: N, reach: Arc<Reach>, on_news: OnNews) -> Self {
        let wish: Arc<(Mutex<Wish>, Condvar)> = Arc::default();
        let w = Arc::downgrade(&wish);
        reach.listen(Arc::new(move || {
            if let Some(w) = w.upgrade() {
                lock(&w.0).rung = true;
                w.1.notify_all();
            }
        }));
        Tunnel { net: Arc::new(net), wish, seen: Mutex::default(), changed: Condvar::new(), answered: Mutex::default(), on_news, reach }
    }

    /// Was von früher bekannt ist. `suspended`: Der Notausgang hat die Sperre ausgesetzt, bis das Verbinden einmal gelingt.
    pub fn recall(&self, a: Option<Answered>, suspended: bool) {
        *lock(&self.answered) = a.filter(|(_, a)| conf::usable(a));
        lock(&self.wish.0).suspended = suspended;
    }

    pub fn suspended(&self) -> bool {
        lock(&self.wish.0).suspended
    }

    #[cfg(test)]
    pub fn net(&self) -> &N {
        &self.net
    }

    pub fn seen(&self) -> Seen {
        *lock(&self.seen)
    }

    /// Was gewünscht ist: ein Tunnel mit dieser Konfiguration, oder keiner, und ob gesperrt wird. Dasselbe noch einmal ändert nichts.
    /// `block` None: unverändert, was immer gerade gilt.
    /// → die Nummer des Wunsches
    pub fn want(&self, c: Option<Arc<Conf>>, block: Option<bool>) -> u64 {
        let mut w = lock(&self.wish.0);
        if w.conf != c || w.block != block {
            (w.conf, w.block) = (c, block);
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

    /// Wartet, bis die Sperre so steht wie gewünscht.
    pub fn wait_block(&self, n: u64, most: Duration) -> Result<(), &'static str> {
        let until = Instant::now() + most;
        let mut s = lock(&self.seen);
        loop {
            if s.wish >= n && s.block_fails {
                return Err("windows");
            }
            let want = lock(&self.wish.0).shut();
            if s.wish >= n && (want.is_none() || s.blocked == want) {
                return Ok(());
            }
            let left = until.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err("windows");
            }
            s = self.changed.wait_timeout(s, left).unwrap_or_else(PoisonError::into_inner).0;
        }
    }

    /// Führt der Dienst? Wenn nicht, sieht er sofort nach, ob er inzwischen darf.
    pub fn takes(&self, most: Duration) -> bool {
        self.until_led(true, most)
    }

    /// Alles abbauen und die App führen lassen
    pub fn give_back(&self, most: Duration) -> Result<(), &'static str> {
        lock(&self.wish.0).yields = true;
        if self.until_led(false, most) {
            Ok(())
        } else {
            lock(&self.wish.0).yields = false;
            Err("windows")
        }
    }

    fn until_led(&self, want: bool, most: Duration) -> bool {
        let until = Instant::now() + most;
        let mut s = lock(&self.seen);
        loop {
            // noch nicht bekannt: Der Faden hat noch nicht begonnen und entscheidet selbst
            if s.leads == Some(want) || (want && s.leads.is_none()) {
                return true;
            }
            let left = until.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return false;
            }
            lock(&self.wish.0).rung = true;
            self.wish.1.notify_all();
            s = self.changed.wait_timeout(s, left.min(Duration::from_millis(200))).unwrap_or_else(PoisonError::into_inner).0;
        }
    }

    pub fn end(&self) {
        lock(&self.wish.0).ended = true;
        self.wish.1.notify_all();
    }

    /// Hält den Tunnel, bis `end`. Danach ist er weg; die Sperre bleibt, wie sie ist.
    pub fn run(&self) {
        let mut now = Now::new(None, 0, Instant::now());
        let mut shut = Shut::default();
        loop {
            let (conf, n, ended, found, want) = {
                let mut w = lock(&self.wish.0);
                w.rung = false;
                let want = w.shut();
                (w.conf.clone(), w.n, w.ended, w.found.take(), want)
            };
            self.wants(&mut shut, want);
            if ended {
                break;
            }
            self.step(&mut now, &mut shut, conf, found, Instant::now());
            self.tell(&now, &shut, n);
            let w = lock(&self.wish.0);
            if w.n == n && !w.ended && !w.rung && w.found.is_none() {
                // wer nichts hält und nichts will, muss auch nicht nachsehen
                if shut.led == Some(true) && now.conf.is_none() && !shut.wanted && !shut.fails && !shut.again && !shut.unknown {
                    drop(self.wish.1.wait(w));
                } else if shut.led == Some(false) {
                    drop(self.wish.1.wait_timeout(w, AGAIN));
                } else {
                    let tick = if now.conf.is_none() || now.answers(Instant::now()) { TICK } else { TICK_CONNECTING };
                    drop(self.wish.1.wait_timeout(w, tick));
                }
            }
        }
        if now.up {
            self.net.down();
        }
        (now.conf, now.up) = (None, false);
        self.tell(&now, &shut, u64::MAX);
    }

    /// Ohne Wunsch gilt, was steht: Wer seine Ablage nicht lesen kann, hebt nichts auf.
    fn wants(&self, s: &mut Shut, want: Option<bool>) {
        let stands = || s.is.as_ref().map(Option::is_some).or_else(|| self.net.blocked());
        let now = want.or_else(stands);
        s.unknown = now.is_none();
        s.wanted = now.unwrap_or(false);
    }

    /// Die Sperre so, wie sie jetzt sein soll. `next`: Diese Gegenstelle kommt gleich dran und muss schon erlaubt sein.
    fn shut(&self, now: &Now, s: &mut Shut, next: Option<SocketAddr>) {
        if s.unknown {
            return;
        }
        let want = s.wanted.then(|| Block {
            tunnel: self.net.luid().filter(|_| now.up),
            peers: next.or(now.to).into_iter().collect(),
            servers: self.reach.servers(),
            own: self.net.own(),
        });
        if s.is.as_ref() != Some(&want) {
            s.fails = self.net.block(want.as_ref()).is_err();
            if !s.fails {
                s.is = Some(want);
            }
        }
        self.reach.is(s.is.as_ref().and_then(Option::as_ref).map(|b| b.servers.clone()));
    }

    fn tell(&self, now: &Now, shut: &Shut, n: u64) {
        let t = if now.up { self.net.traffic().unwrap_or_default() } else { Traffic::default() };
        let state = match &now.conf {
            None => State::Off,
            Some(_) if now.answers(Instant::now()) => State::Connected,
            Some(_) => State::Connecting,
        };
        let waits = if state == State::Connecting { now.waits } else { None };
        let blocked = shut.is.as_ref().map(Option::is_some);
        *lock(&self.seen) = Seen { state, waits, sent: t.sent, received: t.received, blocked, block_fails: shut.fails, leads: shut.led, wish: n };
        self.changed.notify_all();
    }

    fn step(&self, now: &mut Now, shut: &mut Shut, conf: Option<Arc<Conf>>, found: Option<(u64, Vec<IpAddr>)>, at: Instant) {
        if !self.leads(now, shut, at) {
            return;
        }
        if conf != now.conf {
            if now.up {
                self.net.down();
            }
            *now = Now::new(conf, now.questions, at);
        }
        // zuerst die Sperre: auch ohne den alten Adapter, falls Windows seine Kennung neu vergibt
        self.shut(now, shut, None);
        self.go_on(now, shut, found, at);
        self.shut(now, shut, None);
    }

    /// Nur wer führt, schaltet. Wer abgibt, baut zuerst ab: Bricht es dabei ab, führt weiter der Dienst und beginnt von vorn; sonst
    /// steht nichts mehr von ihm, auch keine Sperre.
    fn leads(&self, now: &mut Now, shut: &mut Shut, at: Instant) -> bool {
        if shut.led != Some(true) {
            match self.net.lead() {
                None => return false,
                Some(Leads::App) => {
                    lock(&self.wish.0).yields = false;
                    // eine Sperre von früher wäre von der App aus nicht aufzuheben
                    if shut.led.is_none() && self.open(shut) {
                        shut.led = Some(false);
                    }
                    return false;
                }
                Some(Leads::Service) => {
                    self.net.begin();
                    shut.led = Some(true);
                }
            }
        }
        if !lock(&self.wish.0).yields && !self.net.rival() {
            return true;
        }
        if now.up {
            self.net.down();
        }
        *now = Now::new(None, now.questions, at);
        shut.again = !self.open(shut) || !self.net.hand_back();
        if !shut.again {
            shut.led = Some(false);
            {
                let mut w = lock(&self.wish.0);
                (w.yields, w.conf, w.block) = (false, None, Some(false));
                w.n += 1;
            }
            self.tell_on(News::Yielded);
        }
        false
    }

    fn tell_on(&self, news: News) {
        (self.on_news)(news, &|c, block| {
            self.want(c, block);
        });
    }

    /// Die Sperre aufheben, ohne dass etwas anderes steht
    fn open(&self, s: &mut Shut) -> bool {
        s.fails = self.net.block(None).is_err();
        if !s.fails {
            s.is = Some(None);
            self.reach.is(None);
        }
        !s.fails
    }

    fn go_on(&self, now: &mut Now, shut: &mut Shut, found: Option<(u64, Vec<IpAddr>)>, at: Instant) {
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
        self.shut(now, shut, Some(to));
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
        // mit jedem neuen, also etwa alle 2 Minuten: Die Adressen hinter einem Namen ändern sich
        let names = c.names();
        if !names.is_empty() {
            self.net.names(names);
        }
        if std::mem::take(&mut lock(&self.wish.0).suspended) {
            self.tell_on(News::Resumed);
        }
        now.next.clear();
        if let Host::Name(name) = &c.endpoint.0 {
            let good = (name.clone(), to.ip());
            let mut a = lock(&self.answered);
            if a.as_ref() != Some(&good) {
                self.tell_on(News::Answered(&good));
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
        let (n, net, wish, name, shut) = (now.questions, self.net.clone(), self.wish.clone(), name.to_string(), lock(&self.wish.0).shut().unwrap_or(true));
        let started = std::thread::Builder::new().spawn(move || {
            let all = net.resolve(&name, shut);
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
        own: Mutex<Vec<conf::Net>>,
        shut: Mutex<Option<Block>>,
        no_block: Mutex<Option<&'static str>>,
        /// Wer führt, für alle gemeinsam wie die Datei. None: wie ohne diese Absprache, der Dienst
        lead: Mutex<Option<Option<Leads>>>,
        rival: AtomicBool,
        /// Das Festhalten scheitert
        no_lead: AtomicBool,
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
        fn lead(&self) -> Option<Leads> {
            lock(&self.lead).unwrap_or(Some(Leads::Service))
        }
        fn rival(&self) -> bool {
            self.rival.load(Ordering::SeqCst)
        }
        fn hand_back(&self) -> bool {
            let done = !self.no_lead.load(Ordering::SeqCst);
            if done {
                self.note("back".into());
                *lock(&self.lead) = Some(Some(Leads::App));
            }
            done
        }
        fn begin(&self) {
            self.note("begin".into());
        }
        fn resolve(&self, _: &str, _: bool) -> Vec<IpAddr> {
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
        fn luid(&self) -> Option<u64> {
            lock(&self.to).map(|_| 7)
        }
        fn own(&self) -> Vec<conf::Net> {
            lock(&self.own).clone()
        }
        fn blocked(&self) -> Option<bool> {
            lock(&self.no_block).is_none().then(|| lock(&self.shut).is_some())
        }
        fn block(&self, b: Option<&Block>) -> Result<(), &'static str> {
            lock(&self.no_block).map_or(Ok(()), Err)?;
            // „nichts aufzuheben“ steht nicht im Protokoll
            if b.is_some() || lock(&self.shut).is_some() {
                self.note(b.map_or("open".into(), |b| format!("shut {:?} {:?}", b.tunnel, b.peers)));
            }
            *lock(&self.shut) = b.cloned();
            Ok(())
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
        shut: Shut,
        at: Instant,
        kept: Arc<Mutex<Vec<(String, IpAddr)>>>,
    }
    impl T {
        fn new(answered: Option<&str>) -> T {
            let kept = Arc::new(Mutex::new(Vec::new()));
            let k = kept.clone();
            let net = Fake { clock: Mutex::new(1), ..Fake::default() };
            let at = Instant::now();
            let t = Tunnel::new(
                net,
                Arc::default(),
                Box::new(move |n, _| match n {
                    News::Answered(a) => lock(&k).push(a.clone()),
                    News::Resumed => lock(&k).push(("resumed".into(), ip("0.0.0.0"))),
                    News::Yielded => lock(&k).push(("yielded".into(), ip("0.0.0.0"))),
                }),
            );
            t.recall(answered.map(|a| (NAMED.to_string(), ip(a))), false);
            let shut = Shut { led: Some(true), ..Shut::default() };
            T { t, now: Now::new(None, 0, at), shut, at, kept }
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
            self.t.step(&mut self.now, &mut self.shut, c.clone(), found, self.at);
            self.t.net.said()
        }
        fn asks(&self) -> bool {
            self.now.asked.is_some()
        }
    }

    /// Solange die App führt, rührt der Dienst nichts an, außer dass er eine eigene Sperre von früher aufhebt.
    #[test]
    fn the_app_leads() {
        let mut t = T::new(None);
        (t.shut.led, t.shut.wanted) = (None, true);
        *lock(&t.t.net.shut) = Some(Block::default());
        let c = Some(conf("192.0.2.1"));
        // nicht festzustellen: nichts ändern
        *lock(&t.t.net.lead) = Some(None);
        assert!(t.step(&c, 0).is_empty() && lock(&t.t.net.shut).is_some());
        *lock(&t.t.net.lead) = Some(Some(Leads::App));
        *lock(&t.t.net.no_block) = Some("windows");
        assert!(t.step(&c, 1).is_empty() && t.shut.led.is_none(), "noch einmal, bis sie weg ist");
        *lock(&t.t.net.no_block) = None;
        assert_eq!(t.step(&c, 1), ["open"]);
        for _ in 0..3 {
            assert!(t.step(&c, 5).is_empty());
        }
        // sie übergibt: zuerst aufräumen, dann wie immer
        *lock(&t.t.net.lead) = Some(Some(Leads::Service));
        let said = t.step(&c, 1);
        assert_eq!((said[0].as_str(), said.last().unwrap().as_str()), ("begin", "shut Some(7) [192.0.2.1:51820]"), "{said:?}");
    }

    /// Er gibt ab, von sich aus bei einer älteren App oder auf Wunsch: erst alles weg, dann steht es in der Datei.
    #[test]
    fn hands_it_back() {
        for asked in [false, true] {
            let mut t = T::new(None);
            t.shut.wanted = true;
            let c = Some(conf("192.0.2.1"));
            lock(&t.t.wish.0).conf = c.clone();
            t.step(&c, 0);
            if asked {
                lock(&t.t.wish.0).yields = true;
            } else {
                t.t.net.rival.store(true, Ordering::SeqCst);
            }
            // Windows lehnt ab, oder es ist nicht festzuhalten: Er führt weiter und versucht es wieder
            *lock(&t.t.net.no_block) = Some("windows");
            assert_eq!(t.step(&c, 1), ["down"]);
            assert_eq!((t.shut.led, t.shut.again), (Some(true), true));
            *lock(&t.t.net.no_block) = None;
            t.t.net.no_lead.store(true, Ordering::SeqCst);
            assert_eq!(t.step(&c, 1), ["open"]);
            assert_eq!((t.shut.led, t.shut.again), (Some(true), true));
            t.t.net.no_lead.store(false, Ordering::SeqCst);
            assert_eq!(t.step(&c, 1), ["back"]);
            assert_eq!((t.shut.led, t.shut.again, lock(&t.kept).pop().unwrap().0.as_str()), (Some(false), false, "yielded"));
            let w = lock(&t.t.wish.0);
            assert!(!w.yields && w.conf.is_none(), "kommt er wieder dran, verbindet er nicht von selbst");
        }
    }

    /// Der Dienst endet an irgendeiner Stelle, und die App auch: Es gibt danach immer genau einen, der führt, und nie eine Sperre von
    /// einem, der nicht führt.
    #[test]
    fn a_crash_anywhere_leaves_exactly_one() {
        for dies in 0..12 {
            let mut t = T::new(None);
            t.shut.wanted = true;
            let c = Some(conf("192.0.2.1"));
            for i in 0..12 {
                if i == dies {
                    // Der Adapter endet mit dem Prozess, die Sperre und die Datei bleiben
                    *lock(&t.t.net.to) = None;
                    (t.now, t.shut) = (Now::new(None, 0, t.at), Shut { wanted: true, ..Shut::default() });
                    lock(&t.t.wish.0).yields = false;
                }
                if i == 3 {
                    *lock(&t.t.net.no_block) = Some("windows");
                    lock(&t.t.wish.0).yields = true;
                }
                if i == 5 {
                    *lock(&t.t.net.no_block) = None;
                    t.t.net.no_lead.store(true, Ordering::SeqCst);
                }
                if i == 7 {
                    t.t.net.no_lead.store(false, Ordering::SeqCst);
                }
                t.step(&c, 1);
                let app = *lock(&t.t.net.lead) == Some(Some(Leads::App));
                let stands = (lock(&t.t.net.to).is_some(), lock(&t.t.net.shut).is_some());
                if app {
                    assert_eq!(stands, (false, false), "{dies} {i}");
                }
            }
            // nicht abgegeben heißt: Er führt und verbindet wieder
            if *lock(&t.t.net.lead) != Some(Some(Leads::App)) {
                assert!(lock(&t.t.net.to).is_some() && lock(&t.t.net.shut).is_some(), "{dies}");
            }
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
        let n = t.want(Some(conf(NAMED)), Some(false));
        assert_eq!(t.wait(n, Duration::from_millis(300), &|| false), Err("no_answer"));
        assert_eq!(t.seen().state, State::Connecting);
        assert_eq!(t.wait(n, soon, &|| true), Err("ended"));
        let began = Instant::now();
        let n = t.want(None, Some(false));
        assert_eq!(t.wait(n, soon, &|| false), Ok(()));
        assert!(began.elapsed() < Duration::from_secs(1));
        t.net.hangs.store(false, Ordering::SeqCst);

        *lock(&t.net.at) = Some(ip("192.0.2.1"));
        let n = t.want(Some(conf("192.0.2.1")), Some(false));
        assert_eq!(t.wait(n, soon, &|| false), Ok(()));
        assert_eq!((t.seen().state, t.seen().sent, t.seen().received), (State::Connected, 1, 2));
        assert_eq!(t.want(Some(conf("192.0.2.1")), Some(false)), n, "dasselbe ist kein neuer Wunsch");
        *lock(&t.net.fails) = Some("driver");
        let n = t.want(Some(conf("192.0.2.3")), Some(false));
        assert_eq!(t.wait(n, soon, &|| false), Err("driver"));
        *lock(&t.net.fails) = None;
        let n = t.want(Some(conf("192.0.2.1")), Some(false));
        assert_eq!(t.wait(n, soon, &|| false), Ok(()));
        t.net.said();
        t.end();
        run.join().unwrap();
        assert_eq!(t.net.said(), ["down"]);
        assert_eq!(t.seen().state, State::Off);
    }

    fn p(s: &str) -> String {
        s.to_string()
    }

    #[test]
    fn the_block_comes_first_and_goes_last() {
        let mut t = T::new(None);
        t.names(&["192.0.2.1", "192.0.2.2"]);
        *lock(&t.t.net.at) = Some(ip("192.0.2.2"));
        t.shut.wanted = true;
        let c = Some(conf(NAMED));
        assert_eq!(t.step(&c, 0), [p("shut None []")], "gesperrt, bevor jemand nach einem Namen fragt");
        assert_eq!(t.step(&c, 1), ["shut None [192.0.2.1:51820]", "up 192.0.2.1:51820", "shut Some(7) [192.0.2.1:51820]"]);
        assert!(t.step(&c, 1).is_empty(), "gleich geblieben");
        assert_eq!(t.step(&c, 9), ["shut Some(7) [192.0.2.2:51820]", "turn 192.0.2.2:51820"]);
        // ein anderes Netz
        *lock(&t.t.net.own) = vec![(ip("198.51.100.0"), 24)];
        assert_eq!(t.step(&c, 1).len(), 1);
        assert!(t.now.answers(t.at));
        // eine neue Konfiguration: der Filter des alten Adapters geht, bevor es einen neuen gibt
        assert_eq!(
            t.step(&Some(conf("192.0.2.5")), 1),
            ["down", "shut None []", "shut None [192.0.2.5:51820]", "up 192.0.2.5:51820", "shut Some(7) [192.0.2.5:51820]"]
        );
        // nur der Tunnel geht, die Sperre bleibt; dann geht auch sie
        assert_eq!(t.step(&None, 1), ["down", "shut None []"]);
        t.shut.wanted = false;
        assert_eq!(t.step(&None, 1), ["open"]);
    }

    /// Solange die Sperre gewünscht ist, gibt es keinen Augenblick ohne sie, auch nicht, während der Tunnel ab- und wieder aufgebaut
    /// wird: bei einer neuen Konfiguration, einer anderen Adresse, einem Fehler. Und kein Schritt ohne erlaubte Gegenstelle.
    #[test]
    fn no_gap_while_the_tunnel_is_made_anew() {
        let mut t = T::new(None);
        t.names(&["192.0.2.1", "192.0.2.2"]);
        t.shut.wanted = true;
        let (a, b) = (Some(conf(NAMED)), Some(conf("192.0.2.5")));
        let mut shut = false;
        let mut made = 0;
        for i in 0..600u64 {
            *lock(&t.t.net.at) = (i % 7 < 3).then(|| ip("192.0.2.2"));
            *lock(&t.t.net.fails) = (i % 11 == 0).then_some("windows");
            *lock(&t.t.net.clock) += 1;
            let c = [&a, &a, &a, &b, &b, &None][(i / 9 % 6) as usize].clone();
            for what in t.step(&c, i % 13) {
                match what.split(' ').next() {
                    Some("shut") => shut = true,
                    Some("open") => panic!("offen bei {i}"),
                    Some("up" | "turn") => {
                        made += 1;
                        assert!(shut, "{what} ohne Sperre");
                        let to = what.split(' ').nth(1).unwrap().parse().unwrap();
                        assert!(lock(&t.t.net.shut).as_ref().is_some_and(|b| b.peers == [to]) || !t.now.up, "{what}");
                    }
                    _ => {}
                }
                assert!(lock(&t.t.net.shut).is_some());
            }
            // der Filter für den Tunnel gilt nie länger als der Adapter
            assert!(t.now.up || lock(&t.t.net.shut).as_ref().unwrap().tunnel.is_none());
        }
        assert!(made > 20, "{made}");
    }

    #[test]
    fn a_block_from_before_is_lifted_only_when_nobody_wants_it() {
        for wanted in [true, false] {
            let mut t = T::new(None);
            *lock(&t.t.net.shut) = Some(Block::default());
            t.shut.wanted = wanted;
            assert_eq!(t.step(&None, 0), [if wanted { "shut None []" } else { "open" }]);
        }
    }

    #[test]
    fn the_block_is_waited_for_and_survives_the_end() {
        let t = Arc::new(T::new(None).t);
        let r = t.clone();
        let run = std::thread::spawn(move || r.run());
        let soon = Duration::from_secs(5);
        *lock(&t.net.no_block) = Some("windows");
        let n = t.want(None, Some(true));
        assert_eq!(t.wait_block(n, soon), Err("windows"));
        assert_eq!((t.seen().blocked, t.seen().block_fails), (None, true));
        *lock(&t.net.no_block) = None;
        let end = Instant::now() + soon * 2;
        while t.seen().blocked != Some(true) && Instant::now() < end {
            std::thread::sleep(Duration::from_millis(5)); // er versucht es weiter
        }
        assert_eq!(t.wait_block(n, soon), Ok(()));
        // eine Adresse, unter der der Dienst seinen Server fragen will
        let server = "203.0.113.5:443".parse().unwrap();
        t.reach.answered("gc.example.com", ip("203.0.113.5"));
        assert_eq!(t.reach.ask("gc.example.com", 443, &|_| vec![], &|a| if a.is_some() { Ok(()) } else { Err(()) }, &|_| true), Ok(()));
        assert_eq!(lock(&t.net.shut).as_ref().unwrap().servers, [server]);
        let n = t.want(None, Some(false));
        assert_eq!(t.wait_block(n, soon), Ok(()));
        let n = t.want(None, Some(true));
        assert_eq!(t.wait_block(n, soon), Ok(()));
        t.end();
        run.join().unwrap();
        assert!(lock(&t.net.shut).is_some(), "das Ende des Dienstes öffnet nichts");
    }

    /// Ist nicht bekannt, was gilt, bleibt es, wie es ist, auch wenn Windows erst später sagt, was steht.
    #[test]
    fn without_a_wish_nothing_changes() {
        for stands in [true, false] {
            let t = Arc::new(T::new(None).t);
            *lock(&t.net.shut) = stands.then(Block::default);
            *lock(&t.net.no_block) = Some("windows");
            let r = t.clone();
            let run = std::thread::spawn(move || r.run());
            std::thread::sleep(Duration::from_millis(100));
            assert_eq!(t.seen().blocked, None);
            *lock(&t.net.no_block) = None;
            let end = Instant::now() + Duration::from_secs(10);
            while t.seen().blocked.is_none() && Instant::now() < end {
                std::thread::sleep(Duration::from_millis(5));
            }
            assert_eq!((t.seen().blocked, lock(&t.net.shut).is_some()), (Some(stands), stands));
            let n = t.want(None, Some(false));
            assert_eq!((t.wait_block(n, Duration::from_secs(5)), t.seen().blocked), (Ok(()), Some(false)));
            t.end();
            run.join().unwrap();
        }
        // der Notausgang hat sie ausgesetzt, das steht woanders
        let mut t = T::new(None);
        t.t.recall(None, true);
        *lock(&t.t.net.shut) = Some(Block::default());
        let want = lock(&t.t.wish.0).shut();
        t.t.wants(&mut t.shut, want);
        assert_eq!(t.step(&None, 0), ["open"]);
    }

    #[test]
    fn a_suspended_block_returns_with_the_first_answer() {
        let t = Arc::new(T::new(None));
        let (kept, t) = (t.kept.clone(), &t.t);
        t.recall(None, true);
        std::thread::scope(|s| {
            s.spawn(|| t.run());
            let soon = Duration::from_secs(5);
            let c = Some(conf("192.0.2.1"));
            let n = t.want(c, Some(true));
            assert_eq!(t.wait(n, Duration::from_millis(700), &|| false), Err("no_answer"));
            assert_eq!((t.seen().blocked, t.suspended()), (Some(false), true), "ein Versuch genügt nicht");
            *lock(&t.net.at) = Some(ip("192.0.2.1"));
            assert_eq!(t.wait(n, soon, &|| false), Ok(()));
            assert_eq!(t.wait_block(n, soon), Ok(()));
            assert_eq!((t.seen().blocked, t.suspended(), lock(&kept).len()), (Some(true), false, 1));
            t.end();
        });
    }
}
