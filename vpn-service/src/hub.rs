//! Von der Nachricht zur Wirkung: Grenzen, Regeln, Reihenfolge, und wer zuletzt geschaltet hat.

use crate::limits::{Kind, Limits, Pace};
use crate::protocol::{self, Order};
use crate::rules::{self, Caller, Rules};
use serde_json::{json, Value};
use std::collections::{HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const RECENT: usize = 20;

/// Was wirklich schaltet. `status` wartet nie auf einen laufenden Auftrag.
pub trait Engine: Send + Sync {
    fn rules(&self) -> Rules;
    fn status(&self) -> Value;
    /// Den Zugang einrichten, erneuern, nachsehen. Dauert so lange, wie der Server braucht, und hält das Schalten nicht auf.
    fn access(&self, order: &Order) -> Result<(), &'static str>;
    /// `ended`: Ein Trennen kam dazwischen, oder der Dienst hält an: Das Verbinden soll aufhören.
    fn run(&self, order: &Order, ended: &dyn Fn() -> bool) -> Result<(), &'static str>;
}

struct Switched {
    /// Steht auch in der Antwort: daran erkennt die App, dass sie es selbst war
    n: u64,
    at: u64,
    order: Order,
    account: String,
    program: String,
}

/// Einer nach dem anderen, in der Reihenfolge des Eintreffens (ein Mutex allein sichert sie nicht zu).
#[derive(Default)]
struct Queue {
    numbers: Mutex<(u64, u64)>, // die nächste, und wer dran ist
    moved: Condvar,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

pub struct Hub<E> {
    pub engine: E,
    pub limits: Limits,
    queue: Queue,
    disconnects: AtomicU64,
    /// Konten, von denen ein Verbinden wartet
    waiting: Mutex<HashSet<String>>,
    stopping: AtomicBool,
    recent: Mutex<VecDeque<Switched>>,
    /// So lange wartet ein Trennen, wenn es zu viele werden
    pub pause: Duration,
}

/// Ein Name zum Anzeigen: ohne Steuerzeichen und ohne Zeichen, die man nicht sieht oder die die Schreibrichtung ändern.
pub fn plain(s: &str) -> String {
    let hidden = |c: char| {
        c.is_control()
            || matches!(c, '\u{ad}' | '\u{61c}' | '\u{180e}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}' | '\u{fff9}'..='\u{fffb}')
    };
    s.chars().filter(|c| !hidden(*c)).take(80).collect()
}

pub fn refuse(code: &str) -> Value {
    json!({ "ok": false, "code": code })
}

impl<E: Engine> Hub<E> {
    pub fn new(engine: E) -> Self {
        Hub {
            engine,
            limits: Limits::default(),
            queue: Queue::default(),
            disconnects: AtomicU64::new(0),
            waiting: Mutex::default(),
            stopping: AtomicBool::new(false),
            recent: Mutex::default(),
            pause: Duration::from_secs(1),
        }
    }

    /// Der Dienst hält an: Ein laufendes Verbinden hört auf, was wartet, beginnt nicht mehr.
    pub fn end(&self) {
        self.stopping.store(true, Ordering::SeqCst);
        let _n = lock(&self.queue.numbers);
        self.queue.moved.notify_all();
    }

    /// Eine Zeile nach der Begrüßung → die Antwort; Err: auch eine, aber danach endet die Verbindung. `again`: wer jetzt fragt.
    pub fn answer(&self, line: &[u8], caller: &Caller, again: &dyn Fn() -> Option<Caller>) -> Result<Value, Value> {
        let order = protocol::order(line);
        let kind = match order {
            Ok(Order::Status) => Kind::Status,
            Ok(Order::Disconnect) => Kind::Disconnect,
            _ => Kind::Other,
        };
        match self.limits.message(&caller.account, kind, Instant::now()) {
            Pace::Now => {}
            Pace::Later => std::thread::sleep(self.pause),
            Pace::No => return Err(refuse("too_many")),
        }
        let status = order == Ok(Order::Status);
        Ok(match order.and_then(|o| self.carry_out(o, caller, again)) {
            Ok(None) if status => self.status(caller),
            Ok(None) => json!({ "ok": true }),
            Ok(Some(n)) => json!({ "ok": true, "n": n }),
            Err(code) => refuse(code),
        })
    }

    /// → die Nummer des Schaltvorgangs; None: nichts zu schalten
    fn carry_out(&self, order: Order, caller: &Caller, again: &dyn Fn() -> Option<Caller>) -> Result<Option<u64>, &'static str> {
        rules::may(&order, caller, self.engine.rules())?;
        if order == Order::Status {
            return Ok(None);
        }
        if !matches!(order, Order::Disconnect | Order::Look) && !self.limits.switch(&caller.account, Instant::now()) {
            return Err("too_many");
        }
        if !order.switches() {
            return self.engine.access(&order).map(|()| None);
        }
        // mehr als eines nacheinander bringt nichts und hielte die anderen auf
        if order == Order::Connect && !lock(&self.waiting).insert(caller.account.clone()) {
            return Err("waiting");
        }
        let (mine, seen) = {
            let mut n = lock(&self.queue.numbers);
            if order == Order::Disconnect {
                self.disconnects.fetch_add(1, Ordering::SeqCst);
            }
            n.0 += 1;
            (n.0 - 1, self.disconnects.load(Ordering::SeqCst))
        };
        let stopping = || self.stopping.load(Ordering::SeqCst);
        let mut n = lock(&self.queue.numbers);
        while n.1 != mine && !stopping() {
            n = self.queue.moved.wait(n).unwrap_or_else(PoisonError::into_inner);
        }
        let turn = n.1 == mine;
        drop(n);
        if order == Order::Connect {
            lock(&self.waiting).remove(&caller.account);
        }
        // hält der Dienst an, sehen das alle, die warten: niemand ist danach mehr an der Reihe
        if !turn || stopping() {
            return Err("ended");
        }
        let ended = || order == Order::Connect && (stopping() || self.disconnects.load(Ordering::SeqCst) != seen);
        // beim Warten kann sich geändert haben, was gilt, und ob die Sitzung noch benutzt wird
        let now = match again() {
            Some(c) if c.account == caller.account => Ok(c),
            // das Programm ist schon weg: Trennen gilt trotzdem
            None if order == Order::Disconnect => Ok(caller.clone()),
            _ => Err("account"),
        };
        let done =
            now.and_then(|c| rules::may(&order, &c, self.engine.rules())).and_then(|()| if ended() { Err("ended") } else { self.engine.run(&order, &ended) });
        let done = done.map(|()| {
            let at = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
            let mut r = lock(&self.recent);
            let n = r.front().map_or(1, |s| s.n + 1);
            r.truncate(RECENT - 1);
            r.push_front(Switched { n, at, order, account: caller.account.clone(), program: caller.program.clone() });
            Some(n)
        });
        lock(&self.queue.numbers).1 += 1;
        self.queue.moved.notify_all();
        done
    }

    fn status(&self, caller: &Caller) -> Value {
        let r = self.engine.rules();
        let recent: Vec<Value> = lock(&self.recent)
            .iter()
            .map(|s| {
                let you = s.account == caller.account;
                // welche Programme andere benutzen, geht niemanden etwas an
                json!({ "n": s.n, "at": s.at, "order": s.order.name(), "program": if you { s.program.as_str() } else { "" }, "you": you })
            })
            .collect();
        json!({
            "ok": true,
            "vpn": self.engine.status(),
            "rules": { "always_on": r.always_on, "kill_switch": r.kill_switch, "admin_only": r.admin_only },
            "recent": recent,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{mpsc, Arc};
    use std::time::Duration;

    #[derive(Default)]
    struct Fake {
        log: Mutex<Vec<String>>,
        rules: Mutex<Rules>,
        /// Verbinden dauert, bis jemand trennt
        slow: bool,
        fails: bool,
        began: Mutex<Option<mpsc::Sender<()>>>,
    }
    impl Engine for Fake {
        fn rules(&self) -> Rules {
            *lock(&self.rules)
        }
        fn status(&self) -> Value {
            json!({ "state": "x" })
        }
        fn access(&self, o: &Order) -> Result<(), &'static str> {
            lock(&self.log).push(o.name().into());
            Ok(())
        }
        fn run(&self, o: &Order, ended: &dyn Fn() -> bool) -> Result<(), &'static str> {
            if self.fails {
                return Err("not_set_up");
            }
            lock(&self.log).push(format!("{}…", o.name()));
            if let Some(b) = lock(&self.began).take() {
                b.send(()).unwrap();
            }
            if *o == Order::Connect && self.slow {
                let t = Instant::now();
                while !ended() {
                    assert!(t.elapsed() < Duration::from_secs(20));
                    std::thread::sleep(Duration::from_millis(1));
                }
                return Err("ended");
            }
            lock(&self.log).push(format!("…{}", o.name()));
            Ok(())
        }
    }
    fn who(account: &str) -> Caller {
        Caller { account: account.into(), admin: false, active: true, program: "app.exe".into() }
    }
    const CONNECT: &[u8] = br#"{"order":"connect"}"#;
    const DISCONNECT: &[u8] = br#"{"order":"disconnect"}"#;
    const STATUS: &[u8] = br#"{"order":"status"}"#;

    fn ask<E: Engine>(hub: &Hub<E>, line: &[u8], account: &str) -> Value {
        hub.answer(line, &who(account), &|| Some(who(account))).unwrap_or_else(|last| last)
    }

    #[test]
    fn a_disconnect_ends_a_connect() {
        let (tx, rx) = mpsc::channel();
        let hub = Arc::new(Hub::new(Fake { slow: true, began: Mutex::new(Some(tx)), ..Fake::default() }));
        let h = hub.clone();
        let t = std::thread::spawn(move || ask(&h, CONNECT, "a"));
        rx.recv().unwrap();
        assert_eq!(ask(&hub, STATUS, "b")["ok"], true, "der Stand wartet nicht");
        assert_eq!(ask(&hub, DISCONNECT, "b"), json!({ "ok": true, "n": 1 }));
        assert_eq!(t.join().unwrap(), refuse("ended"));
        assert_eq!(*lock(&hub.engine.log), ["connect…", "disconnect…", "…disconnect"]);
    }

    #[test]
    fn a_refused_disconnect_ends_nothing() {
        let hub = Hub::new(Fake::default());
        *lock(&hub.engine.rules) = Rules { always_on: true, ..Rules::default() };
        assert_eq!(ask(&hub, DISCONNECT, "a"), refuse("policy"));
        assert_eq!(hub.disconnects.load(Ordering::SeqCst), 0);
        assert!(lock(&hub.engine.log).is_empty());
    }

    #[test]
    fn one_after_the_other() {
        let hub = Arc::new(Hub::new(Fake::default()));
        let all: Vec<_> = (0..40)
            .map(|i| {
                let h = hub.clone();
                std::thread::spawn(move || ask(&h, br#"{"order":"killswitch","on":true}"#, &i.to_string()))
            })
            .collect();
        assert!(all.into_iter().all(|t| t.join().unwrap()["ok"] == true));
        let log = lock(&hub.engine.log);
        assert!(log.len() == 80 && log.chunks(2).all(|c| c == ["killswitch_on…", "…killswitch_on"]));
        assert_eq!(ask(&hub, STATUS, "x")["recent"].as_array().unwrap().len(), RECENT);
    }

    #[test]
    fn who_switched_last() {
        let hub = Hub::new(Fake::default());
        assert_eq!(ask(&hub, CONNECT, "konto-a")["n"], 1);
        assert_eq!(ask(&hub, DISCONNECT, "konto-b")["n"], 2);
        let s = ask(&hub, STATUS, "konto-a");
        let seen: Vec<_> = s["recent"].as_array().unwrap().iter().map(|r| (r["order"].as_str().unwrap(), r["you"] == true)).collect();
        assert_eq!(seen, [("disconnect", false), ("connect", true)]);
        assert!(!s.to_string().contains("konto"), "welches Konto, sagt er nicht");
        assert_eq!([&s["recent"][0]["program"], &s["recent"][1]["program"]], ["", "app.exe"], "Programme anderer auch nicht");
    }

    #[test]
    fn too_many_and_what_did_not_work() {
        let hub = Hub::new(Fake { fails: true, ..Fake::default() });
        let codes: Vec<_> = (0..12).map(|_| ask(&hub, CONNECT, "a")["code"].as_str().unwrap().to_string()).collect();
        assert!(codes[..10].iter().all(|c| c == "not_set_up") && codes[10..].iter().all(|c| c == "too_many"));
        assert_eq!(ask(&hub, STATUS, "a")["recent"], json!([]), "gemerkt wird nur, was geschaltet hat");
    }

    #[test]
    fn the_access_is_not_something_that_switches() {
        let (tx, rx) = mpsc::channel();
        let hub = Arc::new(Hub::new(Fake { slow: true, began: Mutex::new(Some(tx)), ..Fake::default() }));
        let h = hub.clone();
        let t = std::thread::spawn(move || ask(&h, CONNECT, "a"));
        rx.recv().unwrap();
        // es wartet nicht auf das Verbinden und steht nicht unter den Schaltvorgängen
        assert_eq!(ask(&hub, br#"{"order":"look"}"#, "b"), json!({ "ok": true }));
        assert_eq!(ask(&hub, br#"{"order":"renew","key":"k"}"#, "b"), json!({ "ok": true }));
        assert_eq!(ask(&hub, br#"{"order":"setup","server":"s","key":"k"}"#, "b"), refuse("admin_needed"));
        assert_eq!(ask(&hub, STATUS, "b")["recent"], json!([]));
        assert_eq!(ask(&hub, DISCONNECT, "b")["ok"], true);
        t.join().unwrap();
        // erneuern ist wie Schalten begrenzt, nachsehen wie jede Nachricht
        let codes = |line: &[u8]| (0..12).filter(|_| ask(&hub, line, "c")["ok"] == true).count();
        assert_eq!((codes(br#"{"order":"renew","key":"k"}"#), codes(br#"{"order":"look"}"#)), (10, 12));
    }

    #[test]
    fn disconnecting_is_never_refused_by_a_count() {
        let mut hub = Hub::new(Fake::default());
        hub.pause = Duration::from_millis(1);
        while ask(&hub, b"x", "a")["code"] != "too_many" {}
        while ask(&hub, CONNECT, "a")["code"] != "too_many" {}
        assert!((0..200).all(|_| ask(&hub, DISCONNECT, "a")["ok"] == true));
        assert_eq!(ask(&hub, STATUS, "a")["ok"], true, "der Stand zählt für sich");
    }

    /// Ein Verbinden von „a“, das läuft, bis etwas es beendet
    fn running() -> (Arc<Hub<Fake>>, std::thread::JoinHandle<Value>) {
        let (tx, rx) = mpsc::channel();
        let hub = Arc::new(Hub::new(Fake { slow: true, began: Mutex::new(Some(tx)), ..Fake::default() }));
        let h = hub.clone();
        let t = std::thread::spawn(move || ask(&h, CONNECT, "a"));
        rx.recv().unwrap();
        (hub, t)
    }
    fn in_line(hub: &Hub<Fake>, n: u64) {
        let t = Instant::now();
        while lock(&hub.queue.numbers).0 != n {
            assert!(t.elapsed() < Duration::from_secs(20));
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    #[test]
    fn one_account_lets_one_connect_wait() {
        let (hub, first) = running();
        let h = hub.clone();
        let second = std::thread::spawn(move || ask(&h, CONNECT, "a"));
        in_line(&hub, 2);
        assert_eq!(ask(&hub, CONNECT, "a"), refuse("waiting"));
        let h = hub.clone();
        let other = std::thread::spawn(move || ask(&h, CONNECT, "b"));
        in_line(&hub, 3);
        assert_eq!(ask(&hub, DISCONNECT, "b")["ok"], true);
        for t in [first, second, other] {
            assert_eq!(t.join().unwrap(), refuse("ended"));
        }
        assert!(lock(&hub.waiting).is_empty());
    }

    #[test]
    fn the_end_of_the_service_ends_what_runs_and_what_waits() {
        for _ in 0..200 {
            end_once();
        }
    }

    fn end_once() {
        let (hub, first) = running();
        let h = hub.clone();
        let second = std::thread::spawn(move || ask(&h, br#"{"order":"killswitch","on":true}"#, "b"));
        in_line(&hub, 2);
        hub.end();
        assert_eq!([first.join().unwrap(), second.join().unwrap()], [refuse("ended"), refuse("ended")]);
        assert_eq!(*lock(&hub.engine.log), ["connect…"]);
        assert_eq!(ask(&hub, DISCONNECT, "a"), refuse("ended"), "danach beginnt nichts mehr");
    }

    #[test]
    fn who_asks_is_looked_at_again_after_waiting() {
        let hub = Hub::new(Fake::default());
        let left = Caller { active: false, ..who("a") };
        for (line, now, want) in [
            (CONNECT, Some(left.clone()), refuse("session")),
            (DISCONNECT, Some(left), refuse("session")),
            (CONNECT, Some(who("b")), refuse("account")),
            (CONNECT, None, refuse("account")),
            (DISCONNECT, None, json!({ "ok": true, "n": 1 })),
        ] {
            assert_eq!(hub.answer(line, &who("a"), &|| now.clone()), Ok(want));
        }
    }

    #[test]
    fn names_to_show() {
        assert_eq!(plain("gate\u{202e}exe.txt\u{200b}\n\u{2066}ü.exe"), "gateexe.txtü.exe");
        assert_eq!(plain(&"ä".repeat(100)).chars().count(), 80);
    }
}
