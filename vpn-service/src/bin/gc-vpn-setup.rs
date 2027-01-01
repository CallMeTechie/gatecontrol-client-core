//! gc-vpn-setup.exe: richtet den Dienst ein, erneuert und entfernt ihn. Aufgerufen wird es vom Installer und von der App, mit
//! Administratorrechten. Die Dateien liegen neben ihm.
//!
//!   install   einrichten, oder erneuern
//!   update    erneuern, wenn es ihn gibt
//!   remove    alles entfernen: Dienst, Sperre, Dateien und was er sich gemerkt hat
//!   state     welche Fassung eingerichtet ist, und welche dieses Programm mitbringt
//!
//! Eine Zeile JSON: {"ok":true,"done":"new"|"same"|"none"|"removed"} oder {"ok":false,"code","step","error"}. `rolled_back`: Die neue
//! Fassung meldete sich nicht, es läuft wieder die davor. Ende mit 0 heißt ok.

#[cfg(not(windows))]
fn main() {}

#[cfg(windows)]
fn main() {
    use gc_vpn::setup::{install, remove, Done, Number, Place};
    use gc_vpn::win::{setup::Pc, Failed};
    use serde_json::json;
    // beim Bauen festgelegt (build.rs); ohne Angabe 1
    let n: Number = env!("GC_VPN_NUMBER").parse().expect("GC_VPN_NUMBER");
    let what = std::env::args().nth(1).unwrap_or_default();
    let (v, ok) = match Pc::new(n) {
        Err(Failed(step, error)) => (json!({ "ok": false, "code": step, "error": error }), false),
        Ok(pc) => {
            let r = match what.as_str() {
                "install" => install(&pc, n, true),
                "update" => install(&pc, n, false),
                "remove" => remove(&pc),
                "state" => match pc.service() {
                    Ok(now) => {
                        println!("{}", json!({ "ok": true, "installed": now, "brings": n }));
                        return;
                    }
                    Err(e) => Err(e),
                },
                _ => Err("what"),
            };
            match r {
                Ok(d) => {
                    let done = match d {
                        Done::None => "none",
                        Done::Same => "same",
                        Done::New => "new",
                        Done::Removed => "removed",
                    };
                    (json!({ "ok": true, "done": done }), true)
                }
                Err(code) => (json!({ "ok": false, "code": code, "step": pc.last.get().map(|f| f.0), "error": pc.last.get().map(|f| f.1) }), false),
            }
        }
    };
    println!("{v}");
    if !ok {
        std::process::exit(1);
    }
}
