//! Was der Dienst über dieses Gerät weiß: sein Zugang, was vorgeschrieben ist, und wann er wieder nachsieht.

use crate::access::{Access, Ask, Changed, Why};
use crate::block::Case;
use crate::conf::{self, Conf};
use crate::hub::Engine;
use crate::protocol::Order;
use crate::reach::Reach;
use crate::route::Ledger;
use crate::rules::Rules;
use crate::store::{Memory, Store};
use crate::tunnel::{Net, News, State, Tunnel, PATIENCE};
use serde_json::{json, Value};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

const EVERY: Duration = Duration::from_secs(5 * 60);
/// Damit nach einem Neustart des Servers nicht alle PCs zugleich fragen
const SPREAD: Duration = Duration::from_secs(60);
/// Neue Netzwerte gelten am Server manchmal erst 3 Minuten auf Probe: Danach noch einmal nachsehen, ob sie geblieben sind
const TRIAL: Duration = Duration::from_secs(210);
/// Kennt der Server den Schlüssel nicht, wird der Abstand bis hierher immer größer
const LONGEST: Duration = Duration::from_secs(60 * 60);

/// Abbauen geht schnell; so lange wartet ein Trennen höchstens
const DOWN: Duration = Duration::from_secs(10);
/// So lange darf die App brauchen, bis sie das VPN losgelassen hat
const TAKES: Duration = Duration::from_secs(5);

struct Known {
    set_up: bool,
    conf: Option<Arc<Conf>>,
    rules: Rules,
    /// Richtlinie: beim Hochfahren von selbst verbinden
    boot: bool,
    /// Richtlinie: alles durch den Tunnel
    no_targets: bool,
    /// Woran es gerade hängt
    problem: Option<&'static str>,
    /// Muss neu eingerichtet werden, weil der Ordner davor beiseitekam
    moved: bool,
    due: Instant,
    refused: u32,
    ended: bool,
}

/// Öffnet die Ablage. `anew`: Ein Administrator richtet neu ein, eine beschädigte Datei darf beiseite.
pub type Open<A> = Box<dyn Fn(bool) -> Result<Access<A>, &'static str> + Send + Sync>;

/// Was der Tunnel sich über das Ende des Dienstes hinaus merkt. Lässt es sich nicht speichern, gilt es trotzdem, bis er endet.
#[derive(Default)]
struct Notes(Mutex<(Option<Store>, Memory)>);

impl Notes {
    /// Ein Schalter für den ganzen PC: gilt nur, wenn er auch gespeichert ist.
    fn set(&self, f: impl FnOnce(&mut Memory)) -> Result<(), &'static str> {
        let mut n = lock(&self.0);
        let mut next = n.1.clone();
        f(&mut next);
        n.0.as_ref().ok_or("store")?.remember(&next).map_err(|_| "store")?;
        n.1 = next;
        Ok(())
    }

    fn change(&self, f: impl FnOnce(&mut Memory)) {
        let mut n = lock(&self.0);
        let before = n.1.clone();
        f(&mut n.1);
        if let (true, Some(s)) = (n.1 != before, &n.0) {
            let _ = s.remember(&n.1);
        }
    }
}

pub struct Device<A, N> {
    open: Open<A>,
    /// None: Der geschützte Ordner oder die Datei darin stimmt nicht
    access: Mutex<Option<Access<A>>>,
    known: Arc<Mutex<Known>>,
    woken: Condvar,
    notes: Arc<Notes>,
    reach: Arc<Reach>,
    ledger: Arc<Ledger>,
    /// Der PC ist gerade hochgefahren, und das ist noch nicht berücksichtigt
    booted: AtomicBool,
    tunnel: Tunnel<N>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Irgendeine Zeit bis `most`
fn spread(most: Duration) -> Duration {
    use std::hash::{BuildHasher, RandomState};
    most.mul_f64(RandomState::new().hash_one(0u8) as f64 / u64::MAX as f64)
}

/// Wann wieder nachgesehen wird. `asked`: Die App hat darum gebeten.
fn next(r: Result<Changed, Why>, asked: bool, refused: u32) -> Duration {
    match r {
        Ok(c) if asked && (c.config || c.policy) => TRIAL,
        Err(Why::Refused | Why::Forbidden) => (EVERY * 2u32.saturating_pow(refused.min(8))).min(LONGEST),
        _ => EVERY,
    }
}

impl Known {
    fn wishes(&self, notes: &Notes) -> (Option<Arc<Conf>>, Option<bool>) {
        let (on, wished, targets) = {
            let n = lock(&notes.0);
            // nicht zu lesen, oder vom Server untersagt: dann alles durch den Tunnel
            (self.rules.always_on || n.1.on, n.1.kill_switch, n.1.targets.as_deref().filter(|_| !self.no_targets).and_then(conf::targets))
        };
        // ausgesetzt ist Sache des Tunnels: Er merkt als Erster, dass das Verbinden gelingt
        let case = Case { prescribed: self.rules.kill_switch, wished, tunnel: on, suspended: false };
        // kam die Ablage beiseite, ist nicht bekannt, was vorgeschrieben war
        let block = if self.moved && !self.set_up { None } else { Some(self.set_up && case.blocks()) };
        let conf = self.conf.clone().filter(|_| on).map(|c| if targets.is_some() { Arc::new(Conf { targets, ..(*c).clone() }) } else { c });
        (conf, block)
    }
}

impl<A: Ask, N: Net> Device<A, N> {
    pub fn new(open: Open<A>, net: N, reach: Arc<Reach>, ledger: Arc<Ledger>) -> Self {
        let notes = Arc::new(Notes::default());
        let n = notes.clone();
        let known = Arc::new(Mutex::new(Known {
            set_up: false,
            conf: None,
            rules: Rules::default(),
            boot: false,
            no_targets: false,
            problem: None,
            moved: false,
            due: Instant::now(),
            refused: 0,
            ended: false,
        }));
        let d = Device {
            open,
            booted: AtomicBool::new(net.booted()),
            access: Mutex::new(None),
            known: known.clone(),
            woken: Condvar::new(),
            notes,
            tunnel: Tunnel::new(
                net,
                reach.clone(),
                Box::new(move |news, want| {
                    n.change(|m| match news {
                        News::Answered(a) => m.answered = Some(a.clone()),
                        News::Resumed => m.suspended = false,
                        News::Yielded => m.on = false,
                    });
                    if let News::Yielded = news {
                        let k = lock(&known);
                        let (conf, block) = k.wishes(&n);
                        want(conf, block);
                    }
                }),
            ),
            reach,
            ledger,
        };
        let _ = d.opened(&mut lock(&d.access), false);
        d
    }

    /// Die Ablage, wenn nötig mit einem neuen Versuch
    fn opened<'a>(&self, a: &'a mut Option<Access<A>>, anew: bool) -> Result<&'a mut Access<A>, Why> {
        if a.is_none() {
            match (self.open)(anew) {
                Ok(now) => {
                    let memory = now.store().memory();
                    self.tunnel.recall(memory.answered.clone(), memory.suspended);
                    let n = self.notes.clone();
                    self.reach.keeps(memory.server.clone(), Box::new(move |a| n.change(|m| m.server = Some(a.clone()))));
                    let n = self.notes.clone();
                    self.ledger.keeps(memory.route, Box::new(move |r| n.change(|m| m.route = r)));
                    *lock(&self.notes.0) = (Some(now.store().clone()), memory);
                    if self.booted.swap(false, Ordering::Relaxed) {
                        let boot = now.kept().policy.unwrap_or_default().boot;
                        self.notes.change(|m| m.on = boot || (m.on && !m.no_boot));
                    }
                    self.note(&now);
                    lock(&self.known).problem = None;
                    *a = Some(now);
                }
                Err(p) => lock(&self.known).problem = Some(p),
            }
        }
        a.as_mut().ok_or(Why::Store)
    }

    /// Nach jeder Änderung: was `status` und die Regeln sagen, ohne auf einen laufenden Abruf zu warten
    fn note(&self, a: &Access<A>) {
        let p = a.kept().policy.unwrap_or_default();
        let conf = a.conf().map(Arc::new);
        let mut k = lock(&self.known);
        k.set_up = a.is_set_up();
        k.conf = conf;
        k.moved = a.kept().moved;
        (k.rules.always_on, k.rules.kill_switch, k.boot, k.no_targets) = (p.always_on, p.kill_switch, p.boot, p.no_targets);
        drop(k);
        self.settle();
    }

    /// Soll der Tunnel stehen? Ja, wenn die Richtlinie es verlangt, oder wenn jemand verbunden und seitdem nicht getrennt hat.
    /// → die Nummer des Wunsches
    fn settle(&self) -> u64 {
        let k = lock(&self.known);
        let (conf, block) = k.wishes(&self.notes);
        self.tunnel.want(conf, block)
    }

    /// Hält den Tunnel, bis `end`; kehrt zurück, wenn er weg ist.
    pub fn hold(&self) {
        self.tunnel.run();
    }

    /// Ein Auftrag zum Zugang. Er hält das Schalten nicht auf.
    fn of_access(&self, order: &Order) -> Result<(), Why> {
        let mut a = lock(&self.access);
        let a = self.opened(&mut a, matches!(order, Order::SetUp { .. }))?;
        let r = match order {
            Order::SetUp { server, key } => a.set_up(server, &key.0).map(|()| Changed { config: true, policy: true }),
            Order::Renew { key } => a.renew(&key.0).map(|()| Changed { config: true, policy: true }),
            _ => a.look(),
        };
        self.note(a);
        self.after(r, true, *order == Order::Look || r.is_ok());
        r.map(|_| ())
    }

    /// `tells`: Das Ergebnis sagt etwas über den geltenden Zugang. Ein abgelehnter neuer Schlüssel tut das nicht.
    fn after(&self, r: Result<Changed, Why>, asked: bool, tells: bool) {
        let mut k = lock(&self.known);
        // Ein Schlüssel, der nichts taugt, darf das nächste Nachsehen nicht aufschieben: Den kann jedes Konto schicken
        if asked && !tells {
            return;
        }
        if tells {
            k.problem = r.err().filter(|w| *w != Why::NotSetUp).map(Why::code);
            k.refused = if matches!(r, Err(Why::Refused | Why::Forbidden)) { k.refused + 1 } else { 0 };
        }
        k.due = Instant::now() + next(r, asked, k.refused.saturating_sub(1)) + if asked { Duration::ZERO } else { spread(SPREAD) };
        drop(k);
        self.woken.notify_all();
    }

    /// Sieht von selbst nach, bis `end`.
    pub fn watch(&self) {
        loop {
            let mut k = lock(&self.known);
            loop {
                let now = Instant::now();
                if k.ended {
                    return;
                }
                if k.due <= now {
                    break;
                }
                let wait = k.due - now;
                k = self.woken.wait_timeout(k, wait).unwrap_or_else(PoisonError::into_inner).0;
            }
            drop(k);
            let r = self.opened(&mut lock(&self.access), false).and_then(|a| {
                let r = a.look();
                self.note(a);
                r
            });
            self.after(r, false, r != Err(Why::Store));
        }
    }

    pub fn end(&self) {
        lock(&self.known).ended = true;
        self.woken.notify_all();
        self.tunnel.end();
    }
}

impl<A: Ask, N: Net> Engine for Device<A, N> {
    fn rules(&self) -> Rules {
        let admin_only = lock(&self.notes.0).1.admin_only;
        Rules { admin_only, ..lock(&self.known).rules }
    }
    fn status(&self) -> Value {
        let k = lock(&self.known);
        let t = self.tunnel.seen();
        let state = match t.state {
            _ if !k.set_up => "not_set_up",
            State::Off => "off",
            State::Connecting => "connecting",
            State::Connected => "connected",
        };
        let mut v = json!({ "state": state });
        if let Some(w) = t.waits.filter(|_| k.set_up) {
            v["waits"] = w.into();
        }
        if t.state == State::Connected {
            (v["sent"], v["received"]) = (t.sent.into(), t.received.into());
        }
        if t.blocked == Some(true) {
            v["blocked"] = true.into();
        }
        if k.set_up {
            let m = lock(&self.notes.0).1.clone();
            if t.leads == Some(false) {
                v["leads"] = "app".into();
            }
            if let Some(b) = if k.boot { Some("required") } else { m.no_boot.then_some("off") } {
                v["boot"] = b.into();
            }
            if let Some(t) = m.targets.as_deref().filter(|_| !k.no_targets) {
                v["targets"] = t.into();
            }
            let said = [("kill_switch", m.kill_switch), ("suspended", self.tunnel.suspended())];
            for (name, _) in said.into_iter().filter(|(_, is)| *is) {
                v[name] = true.into();
            }
            if t.block_fails {
                v["block_problem"] = "windows".into();
            }
        }
        let unreadable = (k.set_up && k.conf.is_none()).then_some(Why::Answer.code());
        if let Some(p) = k.problem.or(unreadable).or(k.moved.then_some("moved")) {
            v["problem"] = p.into();
        }
        v
    }
    fn access(&self, order: &Order) -> Result<(), &'static str> {
        if let Order::Set(s) = order {
            if s.boot == Some(false) && lock(&self.known).boot {
                return Err("policy");
            }
            let some = s.targets.as_deref().filter(|t| !t.is_empty());
            if some.is_some_and(|t| conf::targets(t).is_none_or(|all| all.is_empty())) {
                return Err("invalid");
            }
            if some.is_some() && lock(&self.known).no_targets {
                return Err("policy");
            }
            self.notes.set(|m| {
                if s.targets.is_some() {
                    m.targets = some.map(String::from);
                }
                m.no_boot = s.boot.map_or(m.no_boot, |b| !b);
                m.admin_only = s.admin_only.unwrap_or(m.admin_only);
            })?;
            self.settle();
            return Ok(());
        }
        self.of_access(order).map_err(Why::code)
    }
    fn run(&self, order: &Order, ended: &dyn Fn() -> bool) -> Result<(), &'static str> {
        if *order == Order::HandBack {
            return self.tunnel.give_back(DOWN);
        }
        let (set_up, readable) = {
            let k = lock(&self.known);
            (k.set_up, k.conf.is_some())
        };
        if !set_up {
            return Err("not_set_up");
        }
        // ein Wunsch, den erst ein späterer Wechsel erfüllte, käme unerwartet
        if !matches!(order, Order::Disconnect) && !self.tunnel.takes(TAKES) {
            return Err("app");
        }
        let on = match order {
            Order::Connect => true,
            Order::Disconnect => false,
            Order::KillSwitch(want) => {
                self.notes.change(|m| m.kill_switch = *want);
                return self.tunnel.wait_block(self.settle(), DOWN);
            }
            _ => return Err("invalid"),
        };
        self.notes.change(|m| m.on = on);
        let n = self.settle();
        if on && !readable {
            return Err(Why::Answer.code()); // der Wunsch bleibt: Das nächste Nachsehen holt sie neu
        }
        let r = self.tunnel.wait(n, if on { PATIENCE } else { DOWN }, ended);
        if on && self.tunnel.seen().leads == Some(false) {
            return Err("app"); // dazwischen kam eine ältere App
        }
        r
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::access::{Answer, NoAnswer};
    use crate::block::Block;
    use crate::store::{Kept, Leads, Secret};
    use crate::wire::Traffic;
    use std::net::{IpAddr, SocketAddr};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::mpsc;

    const KEY: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";

    struct Server {
        status: u16,
        auto: &'static str,
        kill: &'static str,
        modes: Value,
        /// Nummer der Konfiguration
        n: u32,
        asked: usize,
    }

    #[derive(Clone)]
    struct Fake {
        server: Arc<Mutex<Server>>,
        gate: Arc<Mutex<Option<mpsc::Receiver<()>>>>,
    }
    impl Ask for Fake {
        fn get(&self, _: &str, path: &str, _: &Secret, _: Option<&str>) -> Result<Answer, NoAnswer> {
            if let Some(gate) = lock(&self.gate).as_ref() {
                let _ = gate.recv();
            }
            let mut f = lock(&self.server);
            f.asked += 1;
            let n = f.n;
            let body = if path.contains("policy") {
                json!({ "policy": { "killSwitch": f.kill, "autoConnect": f.auto, "splitTunnelModes": f.modes } })
            } else if path.ends_with(&format!("hash=h{n}")) {
                json!({ "updated": false })
            } else {
                let text = format!("[Interface]\nPrivateKey = {KEY}\nAddress = 10.8.0.{n}/32\n[Peer]\nPublicKey = {KEY}\nEndpoint = vpn.example.com:1\nAllowedIPs = 0.0.0.0/0\n");
                json!({ "updated": true, "config": text, "hash": format!("h{n}") })
            };
            Ok(Answer { status: f.status, etag: None, body: body.to_string().into_bytes() })
        }
    }

    /// Ein Netz, in dem der Server sofort antwortet, und was damit geschah
    #[derive(Default)]
    struct Line(Mutex<Vec<String>>, AtomicBool, bool, Arc<AtomicBool>, AtomicBool);
    impl Line {
        fn silent() -> Line {
            Line(Mutex::default(), true.into(), false, Arc::default(), false.into())
        }
        /// Der PC ist gerade hochgefahren
        fn booted() -> Line {
            Line(Mutex::default(), false.into(), true, Arc::default(), false.into())
        }
    }
    impl Net for Line {
        /// Das Letzte: Die App führt
        fn lead(&self) -> Option<Leads> {
            Some(if self.4.load(Ordering::SeqCst) { Leads::App } else { Leads::Service })
        }
        fn hand_back(&self) -> bool {
            self.4.store(true, Ordering::SeqCst);
            true
        }
        fn booted(&self) -> bool {
            self.2
        }
        fn resolve(&self, _: &str, _: bool) -> Vec<IpAddr> {
            vec!["192.0.2.1".parse().unwrap()]
        }
        fn up(&self, c: &Conf, _: SocketAddr) -> Result<(), &'static str> {
            lock(&self.0).push(c.addresses[0].0.to_string());
            Ok(())
        }
        fn turn(&self, _: &Conf, _: SocketAddr) -> Result<(), &'static str> {
            Ok(())
        }
        fn tend(&self, _: IpAddr) {}
        fn traffic(&self) -> Option<Traffic> {
            let silent = self.1.load(std::sync::atomic::Ordering::SeqCst);
            Some(Traffic { handshake: if silent { 0 } else { 1 }, sent: 3, received: 4 })
        }
        fn down(&self) {
            lock(&self.0).push("down".into());
        }
        fn luid(&self) -> Option<u64> {
            Some(7)
        }
        fn own(&self) -> Vec<crate::conf::Net> {
            Vec::new()
        }
        fn blocked(&self) -> Option<bool> {
            Some(self.3.load(std::sync::atomic::Ordering::SeqCst))
        }
        fn block(&self, b: Option<&Block>) -> Result<(), &'static str> {
            self.3.store(b.is_some(), std::sync::atomic::Ordering::SeqCst);
            Ok(())
        }
    }

    struct Dir(PathBuf);
    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn device() -> (Arc<Device<Fake, Line>>, Fake, Dir) {
        static N: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let n = N.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let d = std::env::temp_dir().join(format!("gc-vpn-device-{}-{n}", std::process::id()));
        std::fs::create_dir(&d).unwrap();
        let f = Fake {
            server: Arc::new(Mutex::new(Server { status: 200, auto: "user", kill: "required", modes: Value::Null, n: 2, asked: 0 })),
            gate: Arc::default(),
        };
        (Arc::new(Device::new(opens(&f, &d), Line::default(), Arc::default(), Arc::default())), f, Dir(d))
    }
    /// Wie im Dienst: aus der Datei; eine beschädigte kommt nur beiseite, wenn neu eingerichtet wird
    fn opens(f: &Fake, d: &std::path::Path) -> Open<Fake> {
        let (f, d) = (f.clone(), d.to_path_buf());
        Box::new(move |anew| {
            if !d.exists() {
                return Err("folder");
            }
            let s = Store::new(&d);
            let kept = match s.load() {
                Ok(k) => k,
                Err(_) if anew => s.set_aside().map_err(|_| "store")?,
                Err(_) => return Err("store"),
            };
            Ok(Access::new(f.clone(), s, kept))
        })
    }
    fn key() -> Secret {
        Secret(format!("gcs_{}", "a".repeat(64)))
    }
    fn set_up() -> Order {
        Order::SetUp { server: "https://gc.example.com".into(), key: key() }
    }
    fn wait(d: &Device<Fake, Line>) -> Duration {
        lock(&d.known).due.saturating_duration_since(Instant::now())
    }

    #[test]
    fn the_rules_come_from_the_server() {
        let (d, f, _dir) = device();
        assert_eq!(d.status(), json!({ "state": "not_set_up" }));
        assert_eq!(d.access(&Order::Look), Err("not_set_up"));
        assert_eq!(d.status(), json!({ "state": "not_set_up" }), "das ist kein Problem");
        assert_eq!(d.run(&Order::Connect, &|| false), Err("not_set_up"));
        assert_eq!(d.access(&set_up()), Ok(()));
        assert_eq!((d.status(), d.rules()), (json!({ "state": "off" }), Rules { kill_switch: true, ..Rules::default() }));
        lock(&f.server).auto = "always_on";
        assert_eq!(d.access(&Order::Look), Ok(()));
        assert!(d.rules().always_on);
        // ohne Antwort gilt sie weiter
        lock(&f.server).status = 500;
        assert_eq!(d.access(&Order::Look), Err("unreachable"));
        assert_eq!((d.status(), d.rules().always_on), (json!({ "state": "off", "boot": "required", "problem": "unreachable" }), true));
        // ein abgelehnter neuer Schlüssel sagt nichts über den, der gilt
        lock(&f.server).status = 200;
        assert_eq!(d.access(&Order::Look), Ok(()));
        lock(&f.server).status = 401;
        assert_eq!(d.access(&Order::Renew { key: key() }), Err("refused"));
        assert_eq!(d.status(), json!({ "state": "off", "boot": "required" }));
    }

    #[test]
    fn without_a_place_to_keep_it_nothing_is_set_up() {
        let (_, f, dir) = device();
        std::fs::remove_dir(&dir.0).unwrap();
        let d = Arc::new(Device::new(opens(&f, &dir.0), Line::default(), Arc::default(), Arc::default()));
        let asked = || lock(&f.server).asked;
        assert_eq!(d.status(), json!({ "state": "not_set_up", "problem": "folder" }));
        assert_eq!((d.access(&set_up()), d.access(&Order::Look), asked()), (Err("store"), Err("store"), 0));
        // inzwischen geht es wieder
        std::fs::create_dir(&dir.0).unwrap();
        assert_eq!((d.access(&set_up()), d.status()), (Ok(()), json!({ "state": "off" })));
    }

    #[test]
    fn a_broken_store_waits_for_an_administrator() {
        let (_, f, dir) = device();
        std::fs::write(dir.0.join("state.json"), "{").unwrap();
        let d = Arc::new(Device::new(opens(&f, &dir.0), Line::default(), Arc::default(), Arc::default()));
        let w = d.clone();
        let t = std::thread::spawn(move || w.watch());
        for o in [Order::Look, Order::Renew { key: key() }] {
            assert_eq!(d.access(&o), Err("store"));
        }
        assert_eq!(d.status(), json!({ "state": "not_set_up", "problem": "store" }));
        assert_eq!(std::fs::read(dir.0.join("state.json")).unwrap(), b"{");
        assert_eq!((d.access(&set_up()), d.status()), (Ok(()), json!({ "state": "off" })));
        d.end();
        t.join().unwrap();
    }

    #[test]
    fn says_that_it_has_to_be_set_up_again() {
        let (_, f, dir) = device();
        Store::new(&dir.0).save(&Kept { moved: true, ..Kept::default() }).unwrap();
        // auch nach einem Neustart, bis neu eingerichtet ist
        for _ in 0..2 {
            let d = Device::new(opens(&f, &dir.0), Line::default(), Arc::default(), Arc::default());
            assert_eq!(d.access(&Order::Look), Err("not_set_up"));
            assert_eq!(d.status(), json!({ "state": "not_set_up", "problem": "moved" }));
        }
        let d = Device::new(opens(&f, &dir.0), Line::default(), Arc::default(), Arc::default());
        assert_eq!((d.access(&set_up()), d.status()), (Ok(()), json!({ "state": "off" })));
    }

    #[test]
    fn when_it_looks_again() {
        let (d, f, _dir) = device();
        let some = Duration::from_secs(5);
        d.access(&set_up()).unwrap();
        assert!(wait(&d) > TRIAL - some && wait(&d) <= TRIAL);
        d.access(&Order::Look).unwrap();
        assert!(wait(&d) > EVERY - some && wait(&d) <= EVERY);
        lock(&f.server).n = 3;
        d.access(&Order::Look).unwrap();
        assert!(wait(&d) <= TRIAL, "nach einer Änderung früher: Sie kann auf Probe sein");
        lock(&f.server).status = 401;
        let waits: Vec<f64> = (0..6)
            .map(|_| {
                d.access(&Order::Look).unwrap_err();
                wait(&d).as_secs_f64().round()
            })
            .collect();
        assert_eq!(waits, [300.0, 600.0, 1200.0, 2400.0, 3600.0, 3600.0]);
        lock(&f.server).status = 500;
        assert_eq!(d.access(&Order::Look), Err("unreachable"));
        assert!(wait(&d) <= EVERY);
        let some: std::collections::HashSet<_> = (0..100).map(|_| spread(SPREAD)).collect();
        assert!(some.len() > 50 && some.iter().all(|s| *s <= SPREAD));
    }

    #[test]
    fn a_useless_key_puts_nothing_off() {
        let (d, f, _dir) = device();
        d.access(&set_up()).unwrap();
        for k in ["x".to_string(), format!("gcs_{}", "c".repeat(64))] {
            lock(&d.known).due = Instant::now() + Duration::from_secs(5);
            lock(&f.server).status = 401;
            assert!(d.access(&Order::Renew { key: Secret(k.clone()) }).is_err());
            assert!(wait(&d) <= Duration::from_secs(5));
            let other = Order::SetUp { server: "https://other.example.com".into(), key: Secret(k) };
            assert!(d.access(&other).is_err());
            assert!(wait(&d) <= Duration::from_secs(5));
            assert_eq!(d.status(), json!({ "state": "off" }), "über den geltenden Zugang sagt es nichts");
            lock(&f.server).status = 200;
        }
    }

    #[test]
    fn it_looks_by_itself_and_ends() {
        let (d, f, _dir) = device();
        d.access(&set_up()).unwrap();
        let before = lock(&f.server).asked;
        lock(&f.server).auto = "always_on";
        let w = d.clone();
        let t = std::thread::spawn(move || w.watch());
        lock(&d.known).due = Instant::now();
        d.woken.notify_all();
        let end = Instant::now() + Duration::from_secs(10);
        while !d.rules().always_on && Instant::now() < end {
            std::thread::sleep(Duration::from_millis(1));
        }
        assert!(d.rules().always_on);
        std::thread::sleep(Duration::from_millis(50));
        assert_eq!(lock(&f.server).asked, before + 2, "einmal, nicht immer wieder");
        assert!(wait(&d) > EVERY - Duration::from_secs(5) && wait(&d) <= EVERY + SPREAD);
        d.end();
        t.join().unwrap();
    }

    #[test]
    fn a_slow_server_holds_up_nobody_else() {
        let (d, f, _dir) = device();
        d.access(&set_up()).unwrap();
        let h = held(&d);
        let (tx, rx) = mpsc::channel();
        *lock(&f.gate) = Some(rx);
        let w = d.clone();
        let t = std::thread::spawn(move || w.access(&Order::Look));
        std::thread::sleep(Duration::from_millis(50));
        let began = Instant::now();
        assert_eq!((d.status(), d.rules().kill_switch), (json!({ "state": "off", "blocked": true }), true), "vorgeschrieben: auch ohne Tunnel");
        assert_eq!((d.run(&Order::Connect, &|| false), d.run(&Order::Disconnect, &|| false)), (Ok(()), Ok(())));
        assert!(began.elapsed() < Duration::from_secs(1));
        drop(tx);
        assert_eq!(t.join().unwrap(), Ok(()));
        d.end();
        h.join().unwrap();
    }

    /// Der Faden, der den Tunnel hält, wie im Dienst
    fn held(d: &Arc<Device<Fake, Line>>) -> std::thread::JoinHandle<()> {
        let d = d.clone();
        std::thread::spawn(move || d.hold())
    }
    /// Wartet, bis der Tunnel so steht
    fn until(d: &Device<Fake, Line>, state: &str) {
        let end = Instant::now() + Duration::from_secs(10);
        while d.status()["state"] != state {
            assert!(Instant::now() < end, "{} statt {state}", d.status());
            std::thread::sleep(Duration::from_millis(2));
        }
    }

    /// Die Schalter für den ganzen PC, über das Hochfahren und über einen Absturz hinaus
    #[test]
    fn what_holds_for_the_whole_pc() {
        let (d, f, dir) = device();
        let set = |boot, admin_only| Order::Set(crate::protocol::Settings { boot, admin_only, targets: None });
        d.access(&set_up()).unwrap();
        let on = |d: &Device<Fake, Line>| lock(&d.notes.0).1.on;
        let anew = |line| Device::new(opens(&f, &dir.0), line, Arc::default(), Arc::default());
        d.notes.change(|m| m.on = true);
        assert!(on(&anew(Line::booted())), "verbunden gelassen: von selbst, wie bisher");
        d.access(&set(Some(false), None)).unwrap();
        assert_eq!((d.status()["boot"].as_str(), d.rules().admin_only), (Some("off"), false));
        assert!(on(&d), "was steht, bleibt");
        assert!(on(&anew(Line::default())), "ein Absturz oder ein Update ist kein Hochfahren");
        assert!(!on(&anew(Line::booted())));
        assert!(!on(&anew(Line::default())), "und dabei bleibt es, bis jemand verbindet");
        // der andere Schalter ändert daran nichts
        let d = anew(Line::default());
        d.access(&set(None, Some(true))).unwrap();
        let d = anew(Line::default());
        assert_eq!((d.status()["boot"].as_str(), d.rules().admin_only), (Some("off"), true));
        // der Server schreibt es vor: auch wenn jemand getrennt hatte, trennen darf man danach wieder
        lock(&f.server).auto = "required";
        d.access(&Order::Look).unwrap();
        assert_eq!((d.status()["boot"].as_str(), on(&d), d.rules().always_on), (Some("required"), false, false));
        assert_eq!(d.access(&set(Some(false), Some(false))), Err("policy"));
        assert!(d.rules().admin_only, "nichts davon");
        assert!(!on(&anew(Line::default())) && on(&anew(Line::booted())));
    }

    #[test]
    fn only_some_targets_for_the_whole_pc() {
        let (d, f, _dir) = device();
        d.access(&set_up()).unwrap();
        let h = held(&d);
        d.run(&Order::Connect, &|| false).unwrap();
        let to = |t: &str| d.access(&Order::Set(crate::protocol::Settings { targets: Some(t.into()), ..Default::default() }));
        let ups = || lock(&d.tunnel.net().0).iter().filter(|s| *s != "down").count();
        for bad in ["nas", "# nichts", "10.0.0.0/33"] {
            assert_eq!(to(bad), Err("invalid"), "{bad}");
        }
        assert_eq!((d.status().get("targets"), ups()), (None, 1));
        to("10.20.0.0/16").unwrap();
        assert_eq!(d.status()["targets"], "10.20.0.0/16");
        let again = |n| {
            let end = Instant::now() + Duration::from_secs(10);
            while ups() != n && Instant::now() < end {
                std::thread::sleep(Duration::from_millis(2));
            }
            assert_eq!(ups(), n, "gilt sofort: der Tunnel entsteht neu");
        };
        again(2);
        // ein anderer Schalter lässt sie, wie sie sind
        d.access(&Order::Set(crate::protocol::Settings { admin_only: Some(true), ..Default::default() })).unwrap();
        assert_eq!(d.status()["targets"], "10.20.0.0/16");
        // der Server lässt nur alles zu
        lock(&f.server).modes = json!(["off"]);
        d.access(&Order::Look).unwrap();
        again(3);
        assert_eq!((d.status().get("targets"), to("10.20.0.0/16"), to("")), (None, Err("policy"), Ok(())));
        d.end();
        h.join().unwrap();
    }

    #[test]
    fn a_switch_that_cannot_be_kept_does_not_hold() {
        let (d, _f, dir) = device();
        d.access(&set_up()).unwrap();
        std::fs::remove_dir_all(&dir.0).unwrap();
        assert_eq!(d.access(&Order::Set(crate::protocol::Settings { admin_only: Some(true), ..Default::default() })), Err("store"));
        assert!(!d.rules().admin_only);
    }

    /// Nach einem Absturz ohne „beim Hochfahren“: Der Tunnel kommt zurück, also bleibt auch die gewünschte Sperre
    #[test]
    fn a_crash_opens_nothing() {
        let (d, f, dir) = device();
        lock(&f.server).kill = "user";
        d.access(&set_up()).unwrap();
        d.access(&Order::Set(crate::protocol::Settings { boot: Some(false), ..Default::default() })).unwrap();
        d.notes.change(|m| (m.on, m.kill_switch) = (true, true));
        let d = Arc::new(Device::new(opens(&f, &dir.0), Line::default(), Arc::default(), Arc::default()));
        let h = held(&d);
        until(&d, "connected");
        assert_eq!(d.status()["blocked"], true);
        d.end();
        h.join().unwrap();
    }

    /// Was Windows an Filtern hat, übersteht den Dienst. Kann er beim Start nicht lesen, was gilt, hebt er es nicht auf.
    #[test]
    fn what_cannot_be_read_opens_nothing() {
        let stands = Arc::new(AtomicBool::new(false));
        let (_, f, dir) = device();
        let run = |check: &dyn Fn(&Device<Fake, Line>)| {
            let line = Line(Mutex::default(), false.into(), false, stands.clone(), false.into());
            let d = Arc::new(Device::new(opens(&f, &dir.0), line, Arc::default(), Arc::default()));
            let h = held(&d);
            check(&d);
            d.end();
            h.join().unwrap();
        };
        let soon = |what: &dyn Fn() -> bool| {
            let end = Instant::now() + Duration::from_secs(10);
            while !what() {
                assert!(Instant::now() < end);
                std::thread::sleep(Duration::from_millis(2));
            }
        };
        let is = || stands.load(Ordering::SeqCst);
        run(&|d| {
            d.access(&set_up()).unwrap();
            soon(&is);
        });
        let good = std::fs::read(dir.0.join("state.json")).unwrap();
        // beschädigt: Sie bleibt, und der Stand sagt es
        std::fs::write(dir.0.join("state.json"), "{").unwrap();
        run(&|d| {
            soon(&|| d.status()["blocked"] == true);
            assert_eq!(d.status(), json!({ "state": "not_set_up", "problem": "store", "blocked": true }));
            // neu einrichten scheitert: Auch dann ist noch nicht bekannt, was gilt
            lock(&f.server).status = 500;
            d.access(&set_up()).unwrap_err();
            std::thread::sleep(Duration::from_millis(50));
            assert!(is());
        });
        run(&|d| {
            soon(&|| d.status()["blocked"] == true);
            assert_eq!(d.status()["problem"], "moved");
            // der Server verlangt sie nicht mehr
            (lock(&f.server).status, lock(&f.server).kill) = (200, "user");
            d.access(&set_up()).unwrap();
            soon(&|| !is());
        });
        // nicht zugänglich
        stands.store(true, Ordering::SeqCst);
        let away = dir.0.with_extension("away");
        std::fs::rename(&dir.0, &away).unwrap();
        run(&|d| {
            soon(&|| d.status()["blocked"] == true);
            assert_eq!(d.status()["problem"], "folder");
            // sobald sie gelesen ist, gilt, was darin steht
            std::fs::rename(&away, &dir.0).unwrap();
            d.access(&Order::Look).unwrap();
            soon(&|| !is());
        });
        // gelesen, und darin steht nichts
        stands.store(true, Ordering::SeqCst);
        std::fs::remove_file(dir.0.join("state.json")).unwrap();
        run(&|_| soon(&|| !is()));
        // der Notausgang: auch mit beschädigter Ablage bleibt sie danach weg
        std::fs::write(dir.0.join("state.json"), "{").unwrap();
        run(&|d| {
            soon(&|| d.tunnel.seen().blocked.is_some());
            assert!(!is());
        });
        let s = Store::new(&dir.0);
        std::fs::write(dir.0.join("state.json"), good).unwrap();
        s.remember(&Memory { suspended: true, ..s.memory() }).unwrap();
        stands.store(true, Ordering::SeqCst);
        run(&|_| soon(&|| !is()));
    }

    #[test]
    fn stays_as_the_person_left_it() {
        let (d, f, dir) = device();
        d.access(&set_up()).unwrap();
        let again = |d: Arc<Device<Fake, Line>>, h: std::thread::JoinHandle<()>| {
            d.end();
            h.join().unwrap();
            let d = Arc::new(Device::new(opens(&f, &dir.0), Line::default(), Arc::default(), Arc::default()));
            let h = held(&d);
            (d, h)
        };
        let h = held(&d);
        assert_eq!(d.run(&Order::Connect, &|| false), Ok(()));
        assert_eq!(d.status(), json!({ "state": "connected", "sent": 3, "received": 4, "blocked": true }));
        // ein Neustart ist kein Trennen
        let (d, h) = again(d, h);
        until(&d, "connected");
        assert_eq!(Store::new(&dir.0).memory().answered, Some(("vpn.example.com".into(), "192.0.2.1".parse().unwrap())));
        assert_eq!(d.run(&Order::Disconnect, &|| false), Ok(()));
        assert_eq!(d.status(), json!({ "state": "off", "blocked": true }));
        let (d, h) = again(d, h);
        std::thread::sleep(Duration::from_millis(50));
        assert_eq!(d.status(), json!({ "state": "off", "blocked": true }));
        // die Richtlinie verlangt es: auch ohne dass jemand verbindet, und nur solange sie gilt
        lock(&f.server).auto = "always_on";
        d.access(&Order::Look).unwrap();
        until(&d, "connected");
        lock(&f.server).auto = "user";
        d.access(&Order::Look).unwrap();
        until(&d, "off");
        d.end();
        h.join().unwrap();
    }

    #[test]
    fn the_kill_switch_goes_with_the_persons_wish() {
        let (d, f, dir) = device();
        lock(&f.server).kill = "user";
        d.access(&set_up()).unwrap();
        let h = held(&d);
        let blocked = |d: &Device<Fake, Line>| d.status()["blocked"] == true;
        assert_eq!(d.run(&Order::KillSwitch(true), &|| false), Ok(()));
        assert_eq!(d.status(), json!({ "state": "off", "kill_switch": true }), "ohne Verbinden sperrt es niemanden aus");
        d.run(&Order::Connect, &|| false).unwrap();
        assert!(blocked(&d));
        d.run(&Order::Disconnect, &|| false).unwrap();
        assert!(!blocked(&d));
        d.run(&Order::Connect, &|| false).unwrap();
        d.end();
        h.join().unwrap();
        // nach einem Neustart sofort, auch wenn der Server nicht antwortet; der Notausgang setzt es aus
        for suspended in [false, true] {
            let s = Store::new(&dir.0);
            s.remember(&Memory { suspended, ..s.memory() }).unwrap();
            let d = Arc::new(Device::new(opens(&f, &dir.0), Line::silent(), Arc::default(), Arc::default()));
            let h = held(&d);
            until(&d, "connecting");
            let end = Instant::now() + Duration::from_secs(5);
            while blocked(&d) == suspended && Instant::now() < end {
                std::thread::sleep(Duration::from_millis(2));
            }
            assert_eq!((blocked(&d), d.status()["suspended"] == true), (!suspended, suspended));
            if suspended {
                // ein gelungenes Verbinden beendet das Aussetzen, auch im Gedächtnis
                d.tunnel.net().1.store(false, std::sync::atomic::Ordering::SeqCst);
                until(&d, "connected");
                d.tunnel.wait_block(d.settle(), DOWN).unwrap();
                assert!(blocked(&d) && !s.memory().suspended);
                assert_eq!(d.run(&Order::KillSwitch(false), &|| false), Ok(()));
                assert!(!blocked(&d) && !s.memory().kill_switch);
            }
            d.end();
            h.join().unwrap();
        }
    }

    /// Bekommt er das VPN zurück, gilt sofort, was vorgeschrieben ist; wer nur selbst verbunden hatte, verbindet selbst wieder.
    #[test]
    fn given_back_and_taken_again() {
        for (auto, kill, state, blocked) in [("always_on", "required", "connected", true), ("user", "required", "off", true), ("user", "user", "off", false)] {
            let (d, f, _dir) = device();
            (lock(&f.server).auto, lock(&f.server).kill) = (auto, kill);
            d.access(&set_up()).unwrap();
            let h = held(&d);
            d.run(&Order::Connect, &|| false).unwrap();
            until(&d, "connected");
            d.run(&Order::HandBack, &|| false).unwrap();
            let said = || {
                let s = d.status();
                (s["leads"] == "app", s["state"].as_str().unwrap().to_string(), s["blocked"] == true)
            };
            assert_eq!(said(), (true, "off".into(), false));
            d.tunnel.net().4.store(false, Ordering::SeqCst);
            let want = (false, state.to_string(), blocked);
            let end = Instant::now() + Duration::from_secs(20);
            while said() != want && Instant::now() < end {
                std::thread::sleep(Duration::from_millis(5));
            }
            assert_eq!(said(), want);
            d.end();
            h.join().unwrap();
        }
    }

    #[test]
    fn a_configuration_it_cannot_read_is_no_success_and_is_fetched_again() {
        let (d, f, dir) = device();
        d.access(&set_up()).unwrap();
        // gespeichert von einer anderen Fassung, die mehr kannte
        let s = Store::new(&dir.0);
        let mut k = s.load().unwrap();
        k.config = Some(Secret(format!("{}New = 1\n", k.config.unwrap().0)));
        s.save(&k).unwrap();
        let d = Arc::new(Device::new(opens(&f, &dir.0), Line::default(), Arc::default(), Arc::default()));
        let h = held(&d);
        d.tunnel.wait_block(d.settle(), DOWN).unwrap();
        assert_eq!(d.status(), json!({ "state": "off", "problem": "answer", "blocked": true }), "vorgeschrieben bleibt vorgeschrieben");
        assert_eq!(d.run(&Order::Connect, &|| false), Err("answer"));
        // der Server sagt sonst „unverändert“: gefragt wird nach der ganzen
        assert_eq!(d.access(&Order::Look), Ok(()));
        until(&d, "connected");
        assert!(d.status().get("problem").is_none());
        d.end();
        h.join().unwrap();
    }

    #[test]
    fn a_new_configuration_is_used_at_once() {
        let (d, f, _dir) = device();
        d.access(&set_up()).unwrap();
        let h = held(&d);
        d.run(&Order::Connect, &|| false).unwrap();
        lock(&f.server).n = 7;
        d.access(&Order::Look).unwrap();
        let end = Instant::now() + Duration::from_secs(10);
        while !lock(&d.tunnel.net().0).iter().any(|a| a == "10.8.0.7") {
            assert!(Instant::now() < end);
            std::thread::sleep(Duration::from_millis(2));
        }
        until(&d, "connected");
        d.end();
        h.join().unwrap();
        assert_eq!(*lock(&d.tunnel.net().0), ["10.8.0.2", "down", "10.8.0.7", "down"]);
    }
}
