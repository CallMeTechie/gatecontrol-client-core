//! Von der Nachricht zur Wirkung: Grenzen, Regeln, Reihenfolge, und wer zuletzt geschaltet hat.

use crate::limits::Limits;
use crate::protocol::{self, Order};
use crate::rules::{self, Caller, Rules};
use serde_json::{json, Value};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

const RECENT: usize = 20;

/// Was wirklich schaltet. `status` wartet nie auf einen laufenden Auftrag.
pub trait Engine: Send + Sync {
    fn rules(&self) -> Rules;
    fn status(&self) -> Value;
    /// `ended`: Ein Trennen kam dazwischen, der Auftrag soll aufhören.
    fn run(&self, order: Order, ended: &dyn Fn() -> bool) -> Result<(), &'static str>;
}

/// Solange nichts eingerichtet ist.
pub struct NotSetUp;
impl Engine for NotSetUp {
    fn rules(&self) -> Rules {
        Rules::default()
    }
    fn status(&self) -> Value {
        json!({ "state": "not_set_up" })
    }
    fn run(&self, _: Order, _: &dyn Fn() -> bool) -> Result<(), &'static str> {
        Err("not_set_up")
    }
}

struct Switched {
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
    engine: E,
    pub limits: Limits,
    queue: Queue,
    disconnects: AtomicU64,
    recent: Mutex<VecDeque<Switched>>,
}

pub fn refuse(code: &str) -> Value {
    json!({ "ok": false, "code": code })
}

impl<E: Engine> Hub<E> {
    pub fn new(engine: E) -> Self {
        Hub { engine, limits: Limits::default(), queue: Queue::default(), disconnects: AtomicU64::new(0), recent: Mutex::default() }
    }

    /// Eine Zeile nach der Begrüßung → die Antwort.
    pub fn answer(&self, line: &[u8], caller: &Caller) -> Value {
        match protocol::order(line).and_then(|o| self.carry_out(o, caller).map(|()| o)) {
            Ok(Order::Status) => self.status(caller),
            Ok(_) => json!({ "ok": true }),
            Err(code) => refuse(code),
        }
    }

    fn carry_out(&self, order: Order, caller: &Caller) -> Result<(), &'static str> {
        rules::may(order, caller, self.engine.rules())?;
        if !order.switches() {
            return Ok(());
        }
        if !self.limits.switch(&caller.account, Instant::now()) {
            return Err("too_many");
        }
        let (mine, seen) = {
            let mut n = lock(&self.queue.numbers);
            if order == Order::Disconnect {
                self.disconnects.fetch_add(1, Ordering::SeqCst);
            }
            n.0 += 1;
            (n.0 - 1, self.disconnects.load(Ordering::SeqCst))
        };
        let mut n = lock(&self.queue.numbers);
        while n.1 != mine {
            n = self.queue.moved.wait(n).unwrap_or_else(PoisonError::into_inner);
        }
        drop(n);
        let ended = || order == Order::Connect && self.disconnects.load(Ordering::SeqCst) != seen;
        // die Regeln können sich beim Warten geändert haben
        let done = rules::may(order, caller, self.engine.rules()).and_then(|()| if ended() { Err("ended") } else { self.engine.run(order, &ended) });
        if done.is_ok() {
            let at = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
            let mut r = lock(&self.recent);
            r.truncate(RECENT - 1);
            r.push_front(Switched { at, order, account: caller.account.clone(), program: caller.program.clone() });
        }
        lock(&self.queue.numbers).1 += 1;
        self.queue.moved.notify_all();
        done
    }

    fn status(&self, caller: &Caller) -> Value {
        let r = self.engine.rules();
        let recent: Vec<Value> = lock(&self.recent)
            .iter()
            .map(|s| json!({ "at": s.at, "order": s.order.name(), "program": s.program, "you": s.account == caller.account }))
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
        began: Mutex<Option<mpsc::Sender<()>>>,
    }
    impl Engine for Fake {
        fn rules(&self) -> Rules {
            *lock(&self.rules)
        }
        fn status(&self) -> Value {
            json!({ "state": "x" })
        }
        fn run(&self, o: Order, ended: &dyn Fn() -> bool) -> Result<(), &'static str> {
            lock(&self.log).push(format!("{}…", o.name()));
            if let Some(b) = lock(&self.began).take() {
                b.send(()).unwrap();
            }
            if o == Order::Connect && self.slow {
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

    #[test]
    fn a_disconnect_ends_a_connect() {
        let (tx, rx) = mpsc::channel();
        let hub = Arc::new(Hub::new(Fake { slow: true, began: Mutex::new(Some(tx)), ..Fake::default() }));
        let h = hub.clone();
        let t = std::thread::spawn(move || h.answer(CONNECT, &who("a")));
        rx.recv().unwrap();
        assert_eq!(hub.answer(STATUS, &who("b"))["ok"], true, "der Stand wartet nicht");
        assert_eq!(hub.answer(DISCONNECT, &who("b")), json!({ "ok": true }));
        assert_eq!(t.join().unwrap(), refuse("ended"));
        assert_eq!(*lock(&hub.engine.log), ["connect…", "disconnect…", "…disconnect"]);
    }

    #[test]
    fn a_refused_disconnect_ends_nothing() {
        let hub = Hub::new(Fake::default());
        *lock(&hub.engine.rules) = Rules { always_on: true, ..Rules::default() };
        assert_eq!(hub.answer(DISCONNECT, &who("a")), refuse("policy"));
        assert_eq!(hub.disconnects.load(Ordering::SeqCst), 0);
        assert!(lock(&hub.engine.log).is_empty());
    }

    #[test]
    fn one_after_the_other() {
        let hub = Arc::new(Hub::new(Fake::default()));
        let all: Vec<_> = (0..40)
            .map(|i| {
                let h = hub.clone();
                std::thread::spawn(move || h.answer(br#"{"order":"killswitch","on":true}"#, &who(&i.to_string())))
            })
            .collect();
        assert!(all.into_iter().all(|t| t.join().unwrap()["ok"] == true));
        let log = lock(&hub.engine.log);
        assert!(log.len() == 80 && log.chunks(2).all(|c| c == ["killswitch_on…", "…killswitch_on"]));
        assert_eq!(hub.answer(STATUS, &who("x"))["recent"].as_array().unwrap().len(), RECENT);
    }

    #[test]
    fn who_switched_last() {
        let hub = Hub::new(Fake::default());
        hub.answer(CONNECT, &who("konto-a"));
        hub.answer(DISCONNECT, &who("konto-b"));
        let s = hub.answer(STATUS, &who("konto-a"));
        let seen: Vec<_> = s["recent"].as_array().unwrap().iter().map(|r| (r["order"].as_str().unwrap(), r["you"] == true)).collect();
        assert_eq!(seen, [("disconnect", false), ("connect", true)]);
        assert!(!s.to_string().contains("konto"), "welches Konto, sagt er nicht");
    }

    #[test]
    fn too_many_and_not_set_up() {
        let hub = Hub::new(NotSetUp);
        let codes: Vec<_> = (0..12).map(|_| hub.answer(CONNECT, &who("a"))["code"].as_str().unwrap().to_string()).collect();
        assert!(codes[..10].iter().all(|c| c == "not_set_up") && codes[10..].iter().all(|c| c == "too_many"));
        let s = hub.answer(STATUS, &who("a"));
        assert_eq!((&s["vpn"]["state"], &s["recent"]), (&json!("not_set_up"), &json!([])), "gemerkt wird nur, was geschaltet hat");
    }
}
