//! Was der Dienst über dieses Gerät weiß: sein Zugang, was vorgeschrieben ist, und wann er wieder nachsieht.

use crate::access::{Access, Ask, Changed, Why};
use crate::hub::Engine;
use crate::protocol::Order;
use crate::rules::Rules;
use serde_json::{json, Value};
use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

const EVERY: Duration = Duration::from_secs(5 * 60);
/// Damit nach einem Neustart des Servers nicht alle PCs zugleich fragen
const SPREAD: Duration = Duration::from_secs(60);
/// Neue Netzwerte gelten am Server manchmal erst 3 Minuten auf Probe: Danach noch einmal nachsehen, ob sie geblieben sind
const TRIAL: Duration = Duration::from_secs(210);
/// Kennt der Server den Schlüssel nicht, wird der Abstand bis hierher immer größer
const LONGEST: Duration = Duration::from_secs(60 * 60);

struct Known {
    set_up: bool,
    rules: Rules,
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

pub struct Device<A> {
    open: Open<A>,
    /// None: Der geschützte Ordner oder die Datei darin stimmt nicht
    access: Mutex<Option<Access<A>>>,
    known: Mutex<Known>,
    woken: Condvar,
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

impl<A: Ask> Device<A> {
    pub fn new(open: Open<A>) -> Self {
        let d = Device {
            open,
            access: Mutex::new(None),
            known: Mutex::new(Known { set_up: false, rules: Rules::default(), problem: None, moved: false, due: Instant::now(), refused: 0, ended: false }),
            woken: Condvar::new(),
        };
        let _ = d.opened(&mut lock(&d.access), false);
        d
    }

    /// Die Ablage, wenn nötig mit einem neuen Versuch
    fn opened<'a>(&self, a: &'a mut Option<Access<A>>, anew: bool) -> Result<&'a mut Access<A>, Why> {
        if a.is_none() {
            match (self.open)(anew) {
                Ok(now) => {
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
        let mut k = lock(&self.known);
        k.set_up = a.is_set_up();
        k.moved = a.kept().moved;
        (k.rules.always_on, k.rules.kill_switch) = (p.always_on, p.kill_switch);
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
    }
}

impl<A: Ask> Engine for Device<A> {
    fn rules(&self) -> Rules {
        lock(&self.known).rules
    }
    fn status(&self) -> Value {
        let k = lock(&self.known);
        let mut v = json!({ "state": if k.set_up { "ready" } else { "not_set_up" } });
        if let Some(p) = k.problem.or(k.moved.then_some("moved")) {
            v["problem"] = p.into();
        }
        v
    }
    fn access(&self, order: &Order) -> Result<(), &'static str> {
        self.of_access(order).map_err(Why::code)
    }
    fn run(&self, _: &Order, _: &dyn Fn() -> bool) -> Result<(), &'static str> {
        Err(if lock(&self.known).set_up { "no_tunnel" } else { "not_set_up" })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::access::{Answer, NoAnswer};
    use crate::store::{Kept, Secret, Store};
    use std::path::PathBuf;
    use std::sync::{mpsc, Arc};

    const KEY: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";

    struct Server {
        status: u16,
        auto: &'static str,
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
                json!({ "policy": { "killSwitch": "required", "autoConnect": f.auto } })
            } else if path.ends_with(&format!("hash=h{n}")) {
                json!({ "updated": false })
            } else {
                let text = format!("[Interface]\nPrivateKey = {KEY}\nAddress = 10.8.0.{n}/32\n[Peer]\nPublicKey = {KEY}\nEndpoint = vpn.example.com:1\nAllowedIPs = 0.0.0.0/0\n");
                json!({ "updated": true, "config": text, "hash": format!("h{n}") })
            };
            Ok(Answer { status: f.status, etag: None, body: body.to_string().into_bytes() })
        }
    }

    struct Dir(PathBuf);
    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn device() -> (Arc<Device<Fake>>, Fake, Dir) {
        static N: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let n = N.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let d = std::env::temp_dir().join(format!("gc-vpn-device-{}-{n}", std::process::id()));
        std::fs::create_dir(&d).unwrap();
        let f = Fake { server: Arc::new(Mutex::new(Server { status: 200, auto: "user", n: 2, asked: 0 })), gate: Arc::default() };
        (Arc::new(Device::new(opens(&f, &d))), f, Dir(d))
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
                Err(_) if anew => s.set_aside().map(|()| Kept::default()).map_err(|_| "store")?,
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
    fn wait(d: &Device<Fake>) -> Duration {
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
        assert_eq!((d.status(), d.rules()), (json!({ "state": "ready" }), Rules { kill_switch: true, ..Rules::default() }));
        assert_eq!(d.run(&Order::Connect, &|| false), Err("no_tunnel"));
        lock(&f.server).auto = "always_on";
        assert_eq!(d.access(&Order::Look), Ok(()));
        assert!(d.rules().always_on);
        // ohne Antwort gilt sie weiter
        lock(&f.server).status = 500;
        assert_eq!(d.access(&Order::Look), Err("unreachable"));
        assert_eq!((d.status(), d.rules().always_on), (json!({ "state": "ready", "problem": "unreachable" }), true));
        // ein abgelehnter neuer Schlüssel sagt nichts über den, der gilt
        lock(&f.server).status = 200;
        assert_eq!(d.access(&Order::Look), Ok(()));
        lock(&f.server).status = 401;
        assert_eq!(d.access(&Order::Renew { key: key() }), Err("refused"));
        assert_eq!(d.status(), json!({ "state": "ready" }));
    }

    #[test]
    fn without_a_place_to_keep_it_nothing_is_set_up() {
        let (_, f, dir) = device();
        std::fs::remove_dir(&dir.0).unwrap();
        let d = Arc::new(Device::new(opens(&f, &dir.0)));
        let asked = || lock(&f.server).asked;
        assert_eq!(d.status(), json!({ "state": "not_set_up", "problem": "folder" }));
        assert_eq!((d.access(&set_up()), d.access(&Order::Look), asked()), (Err("store"), Err("store"), 0));
        // inzwischen geht es wieder
        std::fs::create_dir(&dir.0).unwrap();
        assert_eq!((d.access(&set_up()), d.status()), (Ok(()), json!({ "state": "ready" })));
    }

    #[test]
    fn a_broken_store_waits_for_an_administrator() {
        let (_, f, dir) = device();
        std::fs::write(dir.0.join("state.json"), "{").unwrap();
        let d = Arc::new(Device::new(opens(&f, &dir.0)));
        let w = d.clone();
        let t = std::thread::spawn(move || w.watch());
        for o in [Order::Look, Order::Renew { key: key() }] {
            assert_eq!(d.access(&o), Err("store"));
        }
        assert_eq!(d.status(), json!({ "state": "not_set_up", "problem": "store" }));
        assert_eq!(std::fs::read(dir.0.join("state.json")).unwrap(), b"{");
        assert_eq!((d.access(&set_up()), d.status()), (Ok(()), json!({ "state": "ready" })));
        d.end();
        t.join().unwrap();
    }

    #[test]
    fn says_that_it_has_to_be_set_up_again() {
        let (_, f, dir) = device();
        Store::new(&dir.0).save(&Kept { moved: true, ..Kept::default() }).unwrap();
        // auch nach einem Neustart, bis neu eingerichtet ist
        for _ in 0..2 {
            let d = Device::new(opens(&f, &dir.0));
            assert_eq!(d.access(&Order::Look), Err("not_set_up"));
            assert_eq!(d.status(), json!({ "state": "not_set_up", "problem": "moved" }));
        }
        let d = Device::new(opens(&f, &dir.0));
        assert_eq!((d.access(&set_up()), d.status()), (Ok(()), json!({ "state": "ready" })));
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
            assert_eq!(d.status(), json!({ "state": "ready" }), "über den geltenden Zugang sagt es nichts");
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
        let (tx, rx) = mpsc::channel();
        *lock(&f.gate) = Some(rx);
        let w = d.clone();
        let t = std::thread::spawn(move || w.access(&Order::Look));
        std::thread::sleep(Duration::from_millis(50));
        let began = Instant::now();
        assert_eq!((d.status(), d.rules().kill_switch, d.run(&Order::Disconnect, &|| false)), (json!({ "state": "ready" }), true, Err("no_tunnel")));
        assert!(began.elapsed() < Duration::from_secs(1));
        drop(tx);
        assert_eq!(t.join().unwrap(), Ok(()));
    }
}
