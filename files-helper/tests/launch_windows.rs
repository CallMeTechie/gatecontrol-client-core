//! Der Start mit den Rechten einer anderen, normalen Person, wie im Betrieb (nur Windows, CI: .github/workflows/
//! files-helper.yml). Der Runner hat keine Benutzerkontensteuerung, sein Explorer volle Rechte. Deshalb gibt es ein
//! zweites Konto ohne Administratorrechte; ein Prozess davon steht für den Explorer (Merkmal `test-hooks`).
//!   GC_TEST_ADMIN_PID    ein Prozess eines anderen Kontos mit Administratorrechten
//!   GC_TEST_PERSON_PID   dieser Prozess    GC_TEST_PERSON_HOME  Profil des Kontos    GC_TEST_SAFE  Kopie der exe unter „Programme“
#![cfg(all(windows, feature = "test-hooks"))]

mod common;
use common::Client;
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn var(k: &str) -> String {
    std::env::var(k).unwrap_or_else(|_| panic!("{k} fehlt"))
}
fn launch(exe: &Path, more: &[&str]) -> (Client, Value) {
    launch_as(exe, "--shell-pid", &var("GC_TEST_PERSON_PID"), more)
}
fn launch_as(exe: &Path, how: &str, pid: &str, more: &[&str]) -> (Client, Value) {
    let mut a = vec!["launch", how, pid];
    a.extend(more);
    let mut c = Client::start(exe, &a, &[]);
    let v = c.event();
    println!("FILES-INFO: {v}");
    (c, v)
}
fn safe() -> PathBuf {
    PathBuf::from(var("GC_TEST_SAFE"))
}
fn cmd(a: &[&str]) {
    let o = Command::new("cmd").arg("/c").args(a).output().unwrap();
    assert!(o.status.success(), "{a:?}: {}", String::from_utf8_lossy(&o.stderr));
}

/// Ein Ablauf, damit sich die Schritte am Ordner „Downloads“ nicht in die Quere kommen.
#[test]
fn as_the_person_and_no_more() {
    let home = PathBuf::from(var("GC_TEST_PERSON_HOME"));
    let secret = PathBuf::from(r"C:\gc-geheim");
    let _ = fs::remove_dir_all(&secret);
    fs::create_dir(&secret).unwrap();
    fs::write(secret.join("nur-admin.txt"), "geheim").unwrap();
    cmd(&["icacls", r"C:\gc-geheim", "/inheritance:r", "/grant:r", "*S-1-5-32-544:(OI)(CI)F"]);

    let (mut c, v) = launch(&safe(), &[]);
    assert_eq!(v["event"], "launched", "{v}");
    assert_eq!(v["level"], 0x2000);
    assert_eq!(v["sameUser"], false);
    let ready = c.event();
    assert_eq!((&ready["event"], &ready["pid"]), (&json!("ready"), &v["pid"]));

    // W4: eine geschützte Datei liest er nicht, auch nicht über eine Verknüpfung oder Junction der Person
    let bait = home.join("koeder");
    let _ = fs::remove_dir_all(&bait);
    fs::create_dir_all(&bait).unwrap();
    let b = bait.to_string_lossy().to_string();
    cmd(&["mklink", &format!(r"{b}\datei.txt"), r"C:\gc-geheim\nur-admin.txt"]);
    cmd(&["mklink", "/J", &format!(r"{b}\ordner"), r"C:\gc-geheim"]);
    for p in [secret.join("nur-admin.txt"), bait.join("datei.txt"), bait.join("ordner"), bait.join("ordner").join("nur-admin.txt")] {
        let (items, last) = c.choose(&[&p]);
        assert!(items.is_empty(), "{p:?}: {items:?}");
        assert_eq!(last["skipped"]["denied"].as_array().unwrap().len(), 1, "{p:?}: {last}");
    }

    // „Downloads“ ist das der Person
    let s = c.save("setup.exe", b"MZ");
    assert_eq!(s["marked"], true, "{s}");
    let dl = home.join("Downloads");
    assert_eq!(fs::read(dl.join("setup.exe")).unwrap(), b"MZ");
    assert_eq!(fs::read_to_string(dl.join("setup.exe:Zone.Identifier")).unwrap(), "[ZoneTransfer]\r\nZoneId=3\r\n");
    assert_eq!(c.save("setup.exe", b"x")["taken"], true);
    assert_eq!(fs::read(dl.join("setup.exe")).unwrap(), b"MZ");

    // W1: „Downloads“ führt woandershin, wo die Person nicht schreiben darf: nichts entsteht, nichts verschwindet
    let open = c.ask(json!({ "op": "begin" }));
    let part = fs::read_dir(&dl)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .filter(|n| n.starts_with("gc-"))
        .max_by_key(|n| fs::metadata(dl.join(n)).unwrap().modified().unwrap())
        .unwrap();
    fs::write(secret.join(&part), "FREMD").unwrap();
    // die offene Datei hindert Windows am Umbenennen des Ordners: für den Tausch wird er vorher geschlossen
    assert_eq!(c.ask(json!({ "op": "finish", "n": open["n"], "name": "setup.exe" }))["taken"], true);
    fs::rename(&dl, home.join("Downloads-weg")).unwrap();
    cmd(&["mklink", "/J", &dl.to_string_lossy(), r"C:\gc-geheim"]);
    let f = c.ask(json!({ "op": "finish", "n": open["n"], "name": "boese.dll" }));
    assert_eq!(f["error"], "local_denied", "{f}");
    c.ask(json!({ "op": "drop", "n": open["n"] }));
    let n = c.ask(json!({ "op": "begin" }));
    assert_eq!(n["error"], "local_denied", "{n}");
    let mut left: Vec<_> = fs::read_dir(&secret).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
    left.sort();
    assert_eq!(left, [part, "nur-admin.txt".into()]);
    fs::remove_dir(&dl).unwrap();
    fs::rename(home.join("Downloads-weg"), &dl).unwrap();
    c.end();
    println!("FILES-RESULT: ok person");
}

#[test]
fn refused_where_the_person_can_change_the_exe() {
    let d = PathBuf::from(r"C:\Users\Public\gc-portabel");
    fs::create_dir_all(&d).unwrap();
    let exe = d.join("gc-files-helper.exe");
    fs::copy(safe(), &exe).unwrap();
    let (mut c, v) = launch(&exe, &[]);
    assert_eq!((&v["event"], &v["code"]), (&json!("error"), &json!("not_safe")), "{v}");
    assert_eq!(c.event(), Value::Null);
    println!("FILES-RESULT: ok place");
}

/// Ein Explorer mit vollen Rechten, der einem anderen Konto gehört. Welche Stufe er hat, sagt der Starter selbst. (Alle Fälle
/// der Regel: `level_ok` in launch.rs; dasselbe Konto mit ungeteiltem Token: `with_the_real_shell`.)
#[test]
fn refused_for_an_elevated_shell_of_somebody_else() {
    let (mut c, v) = launch_as(&safe(), "--shell-pid", &var("GC_TEST_ADMIN_PID"), &[]);
    assert_eq!((&v["event"], &v["code"]), (&json!("error"), &json!("elevated_shell")), "{v}");
    let detail = v["detail"].as_str().unwrap();
    assert!(detail.contains("Stufe 0x3000") && detail.contains("gleiches Konto false"), "{v}");
    assert_eq!(c.event(), Value::Null);
    println!("FILES-RESULT: ok elevated");
}

/// Die Nummer des Explorers gehört beim Öffnen schon einem anderen Prozess.
#[test]
fn refused_when_the_shell_has_changed() {
    let (mut c, v) = launch_as(&safe(), "--shell-first", &var("GC_TEST_PERSON_PID"), &[]);
    assert_eq!((&v["event"], &v["code"]), (&json!("error"), &json!("no_shell")), "{v}");
    assert!(v["detail"].as_str().unwrap().contains("gewechselt"), "{v}");
    assert_eq!(c.event(), Value::Null);
    println!("FILES-RESULT: ok changed");
}

#[test]
fn only_the_two_pipes_are_inherited() {
    let p = r"C:\gc-offen.txt";
    fs::write(p, "x").unwrap();
    let (mut c, v) = launch(&safe(), &["--secret", p, "--child", "handles"]);
    assert_eq!(v["event"], "launched", "{v}");
    let h = c.event();
    println!("FILES-INFO: {h}");
    assert!(h["files"].is_array(), "{h}");
    assert!(!h.to_string().contains("gc-offen"), "{h}");
    println!("FILES-RESULT: ok handles");
}

#[test]
fn ends_with_the_launcher() {
    use windows::Win32::Foundation::{CloseHandle, WAIT_OBJECT_0};
    use windows::Win32::System::Threading::{OpenProcess, WaitForSingleObject, PROCESS_SYNCHRONIZE};
    let (mut c, v) = launch(&safe(), &[]);
    assert_eq!(c.event()["event"], "ready");
    let h = unsafe { OpenProcess(PROCESS_SYNCHRONIZE, false, v["pid"].as_u64().unwrap() as u32) }.unwrap();
    c.child.kill().unwrap();
    assert_eq!(unsafe { WaitForSingleObject(h, 20_000) }, WAIT_OBJECT_0);
    let _ = unsafe { CloseHandle(h) };
    println!("FILES-RESULT: ok end");
}

/// Der echte Explorer des Runners (dort ohne Benutzerkontensteuerung mit vollen Rechten).
#[test]
fn with_the_real_shell() {
    let mut c = Client::start(&safe(), &["launch"], &[]);
    let v = c.event();
    println!("FILES-INFO: Explorer des Runners: {v}");
    assert!(v["event"] == "launched" || v["code"] == "no_shell", "{v}");
    if v["event"] == "launched" {
        assert_eq!(c.event()["event"], "ready");
        c.end();
    }
    println!("FILES-RESULT: ok shell");
}
