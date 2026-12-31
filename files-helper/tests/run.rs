//! `run` auf jedem System: Auswählen, Lesen, Speichern, falsche Aufträge.

mod common;
use common::{temp, Client};
use serde_json::json;
use std::fs;
use std::path::Path;

fn client(downloads: &Path) -> Client {
    let mut c = Client::start(Path::new(env!("CARGO_BIN_EXE_gc-files-helper")), &["run"], &[("GC_TEST_DOWNLOADS", downloads)]);
    assert_eq!(c.event()["event"], "ready");
    c
}

#[cfg(unix)]
fn link(to: &Path, at: &Path) {
    std::os::unix::fs::symlink(to, at).unwrap();
}
#[cfg(windows)]
fn link(to: &Path, at: &Path) {
    // Junction: braucht anders als ein Symlink keine Rechte
    let ok = std::process::Command::new("cmd").args(["/c", "mklink", "/J"]).arg(plain(at)).arg(plain(to)).status().unwrap();
    assert!(ok.success());
}
#[cfg(windows)]
fn plain(p: &Path) -> String {
    p.to_string_lossy().trim_start_matches(r"\\?\").to_string()
}

#[test]
fn choose_and_read() {
    let d = temp("choose");
    let out = temp("aussen");
    fs::write(out.join("geheim.txt"), "geheim").unwrap();
    fs::create_dir_all(d.join("web/css")).unwrap();
    fs::create_dir(d.join("web/leer")).unwrap();
    fs::write(d.join("web/index.html"), "<p>").unwrap();
    fs::write(d.join("web/css/a.css"), "a{}").unwrap();
    link(&out, &d.join("web/raus"));
    let mut c = client(&d);
    let (items, last) = c.choose(&[&d.join("web")]);
    let seen: Vec<String> = items
        .iter()
        .map(|i| {
            format!(
                "{}:{}",
                i["folders"].as_array().unwrap().iter().map(|x| x.as_str().unwrap()).collect::<Vec<_>>().join("/"),
                i["name"].as_str().unwrap_or("-")
            )
        })
        .collect();
    assert_eq!(seen, ["web/css:a.css", "web:index.html", "web/leer:-"]);
    assert_eq!(last["skipped"]["links"], json!(["web/raus"]));
    // kein Pfad in der Antwort
    assert!(!json!(items).to_string().contains("gcfh-"));

    let n = items[1]["n"].clone();
    assert_eq!(c.ask(json!({ "op": "read", "n": n, "at": 0, "len": 1 }))["error"], "invalid", "erst öffnen");
    assert_eq!(c.ask(json!({ "op": "open", "n": n }))["size"], 3);
    assert_eq!(c.all(json!({ "op": "read", "n": n, "at": 1, "len": 2 }), None).1, b"p>");
    assert_eq!(c.ask(json!({ "op": "read", "n": n, "at": 1, "len": 9 }))["error"], "local_changed");
    assert_eq!(c.ask(json!({ "op": "close", "n": n }))["same"], true);

    // geändert, während gelesen wird, und danach gar nicht mehr zu öffnen
    c.ask(json!({ "op": "open", "n": n }));
    fs::write(d.join("web/index.html"), "<p>mehr").unwrap();
    assert_eq!(c.ask(json!({ "op": "close", "n": n }))["same"], false);
    assert_eq!(c.ask(json!({ "op": "open", "n": n }))["error"], "local_changed");
    // gegen einen Ordner mit einer gleichnamigen Datei getauscht
    let css = items[0]["n"].clone();
    fs::write(out.join("a.css"), "a{}").unwrap();
    fs::rename(d.join("web/css"), d.join("weg")).unwrap();
    link(&out, &d.join("web/css"));
    assert_eq!(c.ask(json!({ "op": "open", "n": css }))["error"], "local_changed");
    c.end();
}

#[test]
fn a_chosen_link_says_where_it_leads() {
    let d = temp("link");
    let out = temp("ziel");
    fs::write(out.join("x.txt"), "x").unwrap();
    link(&out, &d.join("l"));
    let mut c = client(&d);
    let (items, _) = c.choose(&[&d.join("l")]);
    assert_eq!(items.len(), 1);
    assert!(items[0]["link"].as_str().unwrap().contains("ziel"), "{items:?}");
    fs::write(d.join("y"), "y").unwrap();
    assert!(c.choose(&[&d.join("y")]).0[0]["link"].is_null());
    c.end();
}

#[test]
fn wrong_orders() {
    let d = temp("falsch");
    let mut c = client(&d);
    for v in [
        json!({ "op": "exec" }),
        json!({}),
        json!({ "op": "choose", "paths": [] }),
        json!({ "op": "choose", "paths": ["relativ.txt"] }),
        json!({ "op": "choose", "paths": [1] }),
        json!({ "op": "open", "n": 99 }),
        json!({ "op": "open", "n": -1 }),
        json!({ "op": "read", "n": 1, "at": 0, "len": 1u64 << 40 }),
        json!({ "op": "show", "n": 1 }),
        json!({ "op": "finish", "n": 1, "name": "x" }),
    ] {
        assert_eq!(c.ask(v.clone())["error"], "invalid", "{v}");
    }
    let (_, last) = c.choose(&[&d.join("gibt es nicht")]);
    assert_eq!(last["skipped"]["denied"], json!(["gibt es nicht"]));
    // ein Rahmen, der zu lang ist: Schluss
    use std::io::Write;
    c.i.as_mut().unwrap().write_all(&u32::MAX.to_le_bytes()).unwrap();
    assert!(c.child.wait().unwrap().success());
}

/// Ein langsamer Ordner: Lebenszeichen schon beim Durchgehen, vor der ersten Datei.
#[cfg(unix)]
#[test]
fn a_slow_folder_shows_that_it_goes_on() {
    let d = temp("langsam");
    for i in 0..20 {
        fs::write(d.join(format!("{i:02}")), "x").unwrap();
    }
    let exe = Path::new(env!("CARGO_BIN_EXE_gc-files-helper"));
    let mut c = Client::start(exe, &["run"], &[("GC_TEST_DOWNLOADS", &d), ("GC_TEST_SLOW", Path::new("20")), ("GC_TEST_BEAT", Path::new("100"))]);
    assert_eq!(c.event()["event"], "ready");
    let (all, _) = c.all(json!({ "op": "choose", "paths": [d] }), None);
    let first = all.iter().position(|x| x["items"].is_array()).unwrap();
    assert!(first >= 3 && all[..first].iter().all(|x| x["alive"] == true), "{first}");
    assert_eq!(all[first]["items"].as_array().unwrap().len(), 20);
    // andere Aufträge kommen ohne aus
    assert_eq!(c.all(json!({ "op": "forget", "n": 1 }), None).0.len(), 1);
    c.end();
}

/// Abgebrochen, als die Datei schon fertig war: Gelöscht wird nur, was noch genau sie ist.
#[cfg(unix)]
#[test]
fn a_late_drop_takes_only_the_very_file() {
    let d = temp("spaet").join("Downloads");
    let mut c = client(&d);
    let f = d.join("bericht.txt");
    for (case, kept, left) in [
        ("nichts geändert", false, None),
        ("ersetzt", true, Some("PERSON")),
        ("gleich groß ersetzt", true, Some("geladeN")),
        ("bearbeitet", true, Some("geladen+")),
        ("umbenannt und neu", true, Some("PERSON")),
        ("gelöscht", false, None),
    ] {
        let s = c.save("bericht.txt", b"geladen");
        match case {
            "ersetzt" | "gleich groß ersetzt" => {
                fs::write(d.join("neu"), left.unwrap()).unwrap();
                fs::rename(d.join("neu"), &f).unwrap();
            }
            "bearbeitet" => {
                use std::io::Write;
                fs::OpenOptions::new().append(true).open(&f).unwrap().write_all(b"+").unwrap();
            }
            "umbenannt und neu" => {
                fs::rename(&f, d.join("meins.txt")).unwrap();
                fs::write(&f, "PERSON").unwrap();
            }
            "gelöscht" => fs::remove_file(&f).unwrap(),
            _ => {}
        }
        assert_eq!(c.ask(json!({ "op": "drop", "n": s["n"] }))["kept"], kept, "{case}");
        assert_eq!(fs::read_to_string(&f).ok().as_deref(), left, "{case}");
        let _ = fs::remove_file(&f);
    }
    assert_eq!(fs::read_to_string(d.join("meins.txt")).unwrap(), "geladen");
    c.end();
}

/// Der Abbruch wartet schon hinter dem Fertigstellen: Die Datei bekommt ihren Namen nie.
#[cfg(unix)]
#[test]
fn dropped_before_it_is_finished() {
    let d = temp("wartet").join("Downloads");
    let slow = temp("ordner");
    for i in 0..20 {
        fs::write(slow.join(i.to_string()), "").unwrap();
    }
    let exe = Path::new(env!("CARGO_BIN_EXE_gc-files-helper"));
    let mut c = Client::start(exe, &["run"], &[("GC_TEST_DOWNLOADS", &d), ("GC_TEST_SLOW", Path::new("20"))]);
    assert_eq!(c.event()["event"], "ready");
    let n = c.ask(json!({ "op": "begin" }))["n"].clone();
    for (r, o) in [json!({ "op": "choose", "paths": [slow] }), json!({ "op": "finish", "n": n, "name": "a.txt" }), json!({ "op": "drop", "n": n })]
        .into_iter()
        .enumerate()
    {
        let mut o = o;
        o["r"] = json!(100 + r);
        c.raw(b'J', o.to_string().as_bytes());
    }
    let mut seen = vec![];
    while seen.last().is_none_or(|x: &serde_json::Value| x["r"] != 102) {
        seen.push(c.event());
        assert!(!d.join("a.txt").exists());
    }
    assert_eq!(seen[seen.len() - 2]["error"], "invalid");
    assert_eq!(seen.last().unwrap()["kept"], false);
    assert_eq!(fs::read_dir(&d).unwrap().count(), 0);
    c.end();
}

#[cfg(unix)]
#[test]
fn save_and_drop() {
    let d = temp("save").join("Downloads");
    let mut c = client(&d);
    assert!(c.save("a.txt", b"eins")["error"].is_null());
    fs::write(d.join("b.txt"), "alt").unwrap();
    let victim = temp("opfer").join("x");
    link(&victim, &d.join("c.txt"));
    let b = c.ask(json!({ "op": "begin" }));
    for taken in ["a.txt", "b.txt", "c.txt"] {
        assert_eq!(c.ask(json!({ "op": "finish", "n": b["n"], "name": taken }))["taken"], true, "{taken}");
    }
    for bad in ["../x", "a/b", "a:b", "", "x."] {
        assert_eq!(c.ask(json!({ "op": "finish", "n": b["n"], "name": bad }))["error"], "invalid", "{bad}");
    }
    c.ask(json!({ "op": "drop", "n": b["n"] }));
    // auch eine, die eben fertig geworden ist
    let late = c.save("spaet.txt", b"x");
    assert!(d.join("spaet.txt").exists());
    c.ask(json!({ "op": "drop", "n": late["n"] }));
    assert!(!d.join("spaet.txt").exists());
    assert_eq!(fs::read(d.join("a.txt")).unwrap(), b"eins");
    assert_eq!(fs::read(d.join("b.txt")).unwrap(), b"alt");
    assert!(!victim.exists());
    // Client weg, mitten im Speichern: nichts bleibt
    c.ask(json!({ "op": "begin" }));
    c.end();
    let mut left: Vec<_> = fs::read_dir(&d).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
    left.sort();
    assert_eq!(left, ["a.txt", "b.txt", "c.txt"]);
}
