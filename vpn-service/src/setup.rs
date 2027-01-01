//! Den Dienst einrichten, erneuern und entfernen: die Reihenfolge, und was gilt, wenn ein Schritt scheitert. Was Windows dafür tut, steht
//! in `win/setup.rs`.
//!
//! Die Dateien liegen für beide Apps gemeinsam unter „Programme“, je Fassung ein Ordner. Der Dienst wird umgestellt, nicht überschrieben:
//! Die vorige Fassung bleibt liegen, bis die neue sich gemeldet hat.

/// Die Nummer einer Fassung: größer ist neuer
pub type Number = u64;

pub type Failed = &'static str;

pub trait Place {
    /// Auf welche Fassung der Dienst gerade zeigt. None: Es gibt ihn nicht.
    fn service(&self) -> Result<Option<Number>, Failed>;
    /// Die Dateien dieser Fassung ablegen, ganz oder gar nicht
    fn put(&self) -> Result<(), Failed>;
    /// Diese Fassung ist da und unverändert, seit sie sich zuletzt gemeldet hat
    fn good(&self, n: Number) -> bool;
    /// Sie hat sich gemeldet: für `good` festhalten
    fn mark(&self, n: Number);
    /// Welche Fassungen noch liegen
    fn all(&self) -> Vec<Number>;
    fn create(&self, n: Number) -> Result<(), Failed>;
    fn point(&self, n: Number) -> Result<(), Failed>;
    fn stop(&self) -> Result<(), Failed>;
    /// Starten und warten, bis er sich meldet
    fn start(&self) -> Result<(), Failed>;
    /// Den Dienst aus der Verwaltung nehmen
    fn delete(&self) -> Result<(), Failed>;
    /// Die Sperre aufheben und die App führen lassen
    fn let_go(&self) -> Result<(), Failed>;
    /// Der Notausgang im Startmenü. None: weg damit
    fn link(&self, n: Option<Number>) -> Result<(), Failed>;
    /// Die Dateien einer Fassung
    fn drop(&self, n: Number);
    /// Was der Dienst sich gemerkt hat
    fn forget(&self) -> Result<(), Failed>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Done {
    /// Es gibt keinen Dienst, und er war auch nicht verlangt
    None,
    /// Schon da, diese oder eine neuere
    Same,
    New,
    Removed,
}

/// `anyway`: auch wenn es noch keinen Dienst gibt. Sonst nur erneuern.
pub fn install(p: &impl Place, n: Number, anyway: bool) -> Result<Done, Failed> {
    let now = p.service()?;
    let before = match now {
        None if !anyway => return Ok(Done::None),
        None => None,
        Some(c) if c > n && p.good(c) => return Ok(Done::Same),
        // schon umgestellt: fertig, oder beim letzten Mal abgebrochen
        Some(c) if c == n && p.good(c) => return p.start().map(|()| Done::Same),
        Some(c) if c == n => p.all().into_iter().filter(|o| *o != n).max(),
        Some(c) => Some(c),
    };
    if now.is_some() {
        p.stop()?; // solange er läuft, sind seine Dateien belegt; die Sperre bleibt
    }
    let r = p.put().and_then(|()| if now.is_some() { p.point(n) } else { p.create(n) }).and_then(|()| p.start());
    match r {
        Ok(()) => {
            p.mark(n);
            // ohne den Eintrag im Startmenü läuft das VPN trotzdem; beim nächsten Mal wieder
            let _ = p.link(Some(n));
            p.all().into_iter().filter(|o| *o != n && Some(*o) != before).for_each(|o| p.drop(o));
            Ok(Done::New)
        }
        Err(why) => Err(back(p, n, before, why)),
    }
}

/// Die neue meldet sich nicht: eine Fassung zurück. Geht auch das nicht, darf niemand ohne Internet dastehen.
fn back(p: &impl Place, n: Number, before: Option<Number>, why: Failed) -> Failed {
    let _ = p.stop();
    if let Some(b) = before.filter(|b| p.good(*b)) {
        if p.point(b).and_then(|()| p.start()).is_ok() {
            let _ = p.link(Some(b));
            p.drop(n);
            return "rolled_back";
        }
        let _ = p.stop();
    }
    let _ = p.let_go();
    if before.is_none() && p.delete().is_ok() {
        p.drop(n);
    }
    why
}

/// Zuerst die Sperre: Bricht es danach ab, hat der PC Internet, und die App führt.
pub fn remove(p: &impl Place) -> Result<Done, Failed> {
    let there = p.service()?.is_some();
    if there {
        p.stop()?;
    }
    p.let_go()?;
    if there {
        p.delete()?;
    }
    let _ = p.link(None);
    p.all().into_iter().for_each(|n| p.drop(n));
    p.forget()?;
    Ok(if there { Done::Removed } else { Done::None })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::{Cell, RefCell};
    use std::collections::{BTreeMap, BTreeSet};

    const NEW: Number = 7;

    /// Ein PC zum Nachstellen. Jeder Schritt zählt; der `fails`te scheitert, ab dem `dies`ten geschieht nichts mehr.
    #[derive(Default)]
    struct Pc {
        service: Cell<Option<Number>>,
        runs: Cell<Option<Number>>,
        files: RefCell<BTreeSet<Number>>,
        marked: RefCell<BTreeSet<Number>>,
        /// Diese Fassungen melden sich nie
        broken: RefCell<BTreeSet<Number>>,
        blocked: Cell<bool>,
        app_leads: Cell<bool>,
        link: Cell<Option<Number>>,
        steps: Cell<usize>,
        fails: Cell<usize>,
        dies: Cell<usize>,
        log: RefCell<BTreeMap<usize, &'static str>>,
    }
    impl Pc {
        fn with(c: Number) -> Pc {
            let p = Pc::default();
            p.service.set(Some(c));
            p.runs.set(Some(c));
            p.blocked.set(true);
            p.link.set(Some(c));
            p.files.borrow_mut().insert(c);
            p.marked.borrow_mut().insert(c);
            p
        }
        fn step(&self, what: &'static str, f: impl FnOnce()) -> Result<(), Failed> {
            let n = self.steps.get() + 1;
            self.steps.set(n);
            self.log.borrow_mut().insert(n, what);
            if n == self.fails.get() || (self.dies.get() > 0 && n >= self.dies.get()) {
                return Err("step");
            }
            f();
            Ok(())
        }
        fn again(&self) {
            for c in [&self.steps, &self.fails, &self.dies] {
                c.set(0);
            }
        }
    }
    impl Place for Pc {
        fn service(&self) -> Result<Option<Number>, Failed> {
            Ok(self.service.get())
        }
        fn put(&self) -> Result<(), Failed> {
            self.step("put", || {
                self.files.borrow_mut().insert(NEW);
            })
        }
        fn good(&self, n: Number) -> bool {
            self.files.borrow().contains(&n) && self.marked.borrow().contains(&n)
        }
        fn mark(&self, n: Number) {
            let _ = self.step("mark", || {
                self.marked.borrow_mut().insert(n);
            });
        }
        fn all(&self) -> Vec<Number> {
            self.files.borrow().iter().copied().collect()
        }
        fn create(&self, n: Number) -> Result<(), Failed> {
            self.step("create", || self.service.set(Some(n)))
        }
        fn point(&self, n: Number) -> Result<(), Failed> {
            self.step("point", || self.service.set(Some(n)))
        }
        fn stop(&self) -> Result<(), Failed> {
            self.step("stop", || self.runs.set(None))
        }
        fn start(&self) -> Result<(), Failed> {
            let n = self.service.get().unwrap();
            self.step("start", || self.runs.set(Some(n)))?;
            if self.broken.borrow().contains(&n) || !self.files.borrow().contains(&n) {
                self.runs.set(None);
                return Err("silent");
            }
            Ok(())
        }
        fn delete(&self) -> Result<(), Failed> {
            self.step("delete", || self.service.set(None))
        }
        fn let_go(&self) -> Result<(), Failed> {
            self.step("let_go", || {
                self.blocked.set(false);
                self.app_leads.set(true);
            })
        }
        fn link(&self, n: Option<Number>) -> Result<(), Failed> {
            self.step("link", || self.link.set(n))
        }
        fn drop(&self, n: Number) {
            let _ = self.step("drop", || {
                self.files.borrow_mut().remove(&n);
            });
        }
        fn forget(&self) -> Result<(), Failed> {
            self.step("forget", || self.marked.borrow_mut().clear())
        }
    }

    #[test]
    fn for_the_first_time_only_when_asked() {
        let p = Pc::default();
        assert_eq!((install(&p, NEW, false), p.steps.get()), (Ok(Done::None), 0));
        assert_eq!(install(&p, NEW, true), Ok(Done::New));
        assert_eq!((p.runs.get(), p.link.get(), p.all()), (Some(NEW), Some(NEW), vec![NEW]));
        assert_eq!(install(&p, NEW, false), Ok(Done::Same));
    }

    #[test]
    fn a_newer_one_keeps_the_one_before_and_an_older_one_changes_nothing() {
        let p = Pc::with(5);
        p.files.borrow_mut().extend([3, 4]);
        assert_eq!(install(&p, NEW, false), Ok(Done::New));
        assert_eq!((p.runs.get(), p.all(), p.blocked.get()), (Some(NEW), vec![5, NEW], true));
        let p = Pc::with(9);
        assert_eq!((install(&p, NEW, true), p.runs.get(), p.steps.get()), (Ok(Done::Same), Some(9), 0));
    }

    #[test]
    fn a_new_one_that_says_nothing_goes_back_one() {
        let p = Pc::with(5);
        p.broken.borrow_mut().insert(NEW);
        assert_eq!(install(&p, NEW, false), Err("rolled_back"));
        assert_eq!((p.runs.get(), p.link.get(), p.all(), p.blocked.get()), (Some(5), Some(5), vec![5], true));
        // auch die davor ist nicht mehr, wie sie war: dann lieber offen
        let p = Pc::with(5);
        p.broken.borrow_mut().insert(NEW);
        p.marked.borrow_mut().clear();
        assert_eq!(install(&p, NEW, false), Err("silent"));
        assert_eq!((p.runs.get(), p.blocked.get(), p.app_leads.get()), (None, false, true));
        // und beim ersten Mal bleibt nichts zurück
        let p = Pc::default();
        p.broken.borrow_mut().insert(NEW);
        assert_eq!(install(&p, NEW, true), Err("silent"));
        assert_eq!((p.service.get(), p.all()), (None, vec![]));
    }

    /// Ein Schritt scheitert, oder das Programm endet mittendrin: Der Dienst zeigt nie auf Dateien, die es nicht gibt, und der nächste
    /// Versuch gelingt. Scheitert nur etwas, läuft danach eine Fassung, oder die Sperre ist auf.
    #[test]
    fn whatever_breaks_off() {
        for dies in [false, true] {
            for at in 1..12 {
                let p = Pc::with(5);
                if dies { &p.dies } else { &p.fails }.set(at);
                let _ = install(&p, NEW, false);
                let steps = p.log.borrow().clone();
                assert!(p.service.get().is_some_and(|n| p.files.borrow().contains(&n)), "{dies} {at} {steps:?}");
                if !dies {
                    assert!(p.runs.get().is_some() || !p.blocked.get(), "{at} {steps:?}");
                }
                p.again();
                assert!(install(&p, NEW, false).is_ok(), "{dies} {at} {steps:?}");
                assert_eq!(p.runs.get(), Some(NEW), "{dies} {at}");
            }
        }
    }

    #[test]
    fn removes_everything_the_block_first() {
        let p = Pc::with(5);
        p.files.borrow_mut().insert(4);
        assert_eq!(remove(&p), Ok(Done::Removed));
        assert_eq!((p.service.get(), p.runs.get(), p.all(), p.link.get(), p.blocked.get()), (None, None, vec![], None, false));
        assert_eq!(remove(&p), Ok(Done::None));
        for at in 2..8 {
            let p = Pc::with(5);
            p.dies.set(at);
            let _ = remove(&p);
            assert!(at == 2 || !p.blocked.get(), "{at}");
            p.again();
            assert!(remove(&p).is_ok() && p.all().is_empty() && p.service.get().is_none(), "{at}");
        }
    }
}
