//! Aufträge des Clients auf stdin, Antworten auf stdout (PROTOCOL.md). Einer nach dem anderen.

use crate::files::{Files, Item};
use serde_json::{json, Value};
use std::collections::VecDeque;
use std::io::{self, Read, Write};
use std::sync::mpsc;

pub const DATA_MAX: usize = 1024 * 1024;
const FRAME_MAX: usize = 4 * 1024 * 1024;
const BATCH: usize = 500;

/// Rahmen: Länge (u32 LE, ohne sich selbst), Art (`J` JSON, `D` Daten), Inhalt.
fn frame(kind: u8, body: &[u8]) -> io::Result<()> {
    let mut o = io::stdout().lock();
    o.write_all(&(body.len() as u32 + 1).to_le_bytes())?;
    o.write_all(&[kind])?;
    o.write_all(body)?;
    o.flush()
}

pub fn say(v: &Value) -> io::Result<()> {
    frame(b'J', v.to_string().as_bytes())
}

/// Daten zu Auftrag `r`
fn data(r: u64, b: &[u8]) -> io::Result<()> {
    let mut x = Vec::with_capacity(b.len() + 8);
    x.extend_from_slice(&r.to_le_bytes());
    x.extend_from_slice(b);
    frame(b'D', &x)
}

fn next(i: &mut impl Read) -> Option<(u8, Vec<u8>)> {
    let mut l = [0u8; 4];
    i.read_exact(&mut l).ok()?;
    let n = u32::from_le_bytes(l) as usize;
    if n == 0 || n > FRAME_MAX {
        return None;
    }
    let mut b = vec![0u8; n];
    i.read_exact(&mut b).ok()?;
    let kind = b.remove(0);
    Some((kind, b))
}

fn item(i: &Item) -> Value {
    match &i.file {
        Some((n, name, size)) => json!({ "n": n, "name": name, "size": size, "folders": i.folders, "link": i.link }),
        None => json!({ "n": null, "folders": i.folders, "link": i.link }),
    }
}

fn num(v: &Value, k: &str) -> Result<u32, &'static str> {
    v[k].as_u64().and_then(|n| u32::try_from(n).ok()).ok_or("invalid")
}

/// → Err: der Client ist weg
fn one(f: &mut Files, r: u64, v: &Value, body: Option<&[u8]>) -> io::Result<()> {
    let ok = |x: Value| {
        let mut x = x;
        x["r"] = json!(r);
        say(&x)
    };
    let res: Result<Value, &'static str> = (|| match v["op"].as_str().unwrap_or("") {
        "choose" => {
            let paths: Option<Vec<String>> = v["paths"].as_array().map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect());
            let paths = paths.filter(|p| !p.is_empty() && p.len() <= 1000 && Some(p.len()) == v["paths"].as_array().map(Vec::len)).ok_or("invalid")?;
            let (items, s) = f.choose(r, &paths)?;
            for some in items.chunks(BATCH) {
                say(&json!({ "r": r, "more": true, "items": some.iter().map(item).collect::<Vec<_>>() })).map_err(|_| "gone")?;
            }
            Ok(json!({ "skipped": { "links": s.links, "denied": s.denied, "other": s.other, "more": s.more } }))
        }
        "open" => f.open(num(v, "n")?).map(|size| json!({ "size": size })),
        "read" => {
            let len = num(v, "len")? as usize;
            if len == 0 || len > DATA_MAX {
                return Err("invalid");
            }
            let b = f.read(num(v, "n")?, v["at"].as_u64().ok_or("invalid")?, len)?;
            data(r, &b).map_err(|_| "gone")?;
            Ok(Value::Null)
        }
        "close" => Ok(json!({ "same": f.close(num(v, "n")?) })),
        "forget" => {
            f.forget(num(v, "n")?);
            Ok(json!({}))
        }
        "begin" => f.begin().map(|(n, room, max)| json!({ "n": n, "room": room, "nameMax": max })),
        "write" => f.write(num(v, "n")?, body.ok_or("invalid")?).map(|()| json!({})),
        "finish" => f.finish(num(v, "n")?, v["name"].as_str().ok_or("invalid")?).map(|m| match m {
            Some(marked) => json!({ "marked": marked }),
            None => json!({ "taken": true }),
        }),
        "drop" => Ok(json!({ "kept": f.drop_out(num(v, "n")?) })),
        "show" => f.show(num(v, "n")?).map(|ok| json!({ "shown": ok })),
        _ => Err("invalid"),
    })();
    match res {
        Ok(Value::Null) => Ok(()),
        Ok(x) => ok(x),
        Err("gone") => Err(io::ErrorKind::BrokenPipe.into()),
        Err(code) => ok(json!({ "error": code })),
    }
}

type Order = (u64, Value, Option<Vec<u8>>);

/// Ein Auftrag. `write` kommt als JSON, seine Daten im Rahmen direkt danach. None: Ende oder nicht nach der Abmachung.
fn order(i: &mut impl Read) -> Option<Order> {
    let (b'J', b) = next(i)? else { return None };
    let v = serde_json::from_slice::<Value>(&b).ok()?;
    let r = v["r"].as_u64()?;
    let body = if v["op"] == "write" {
        match next(i) {
            Some((b'D', d)) if d.len() <= DATA_MAX => Some(d),
            _ => return None,
        }
    } else {
        None
    };
    Some((r, v, body))
}

pub fn run() -> i32 {
    let mut f = Files::default();
    if say(&json!({ "event": "ready", "protocol": 1, "pid": std::process::id() })).is_err() {
        return 1;
    }
    // gelesen wird nebenher: So ist zu sehen, was hinter einem Auftrag schon wartet
    let (to, from) = mpsc::sync_channel::<Order>(64);
    std::thread::spawn(move || {
        let mut i = io::stdin().lock();
        while let Some(o) = order(&mut i) {
            if to.send(o).is_err() {
                break;
            }
        }
    });
    let mut waiting = VecDeque::new();
    while let Some((r, v, body)) = waiting.pop_front().or_else(|| from.recv().ok()) {
        if v["op"] == "finish" {
            waiting.extend(from.try_iter());
            // schon abgebrochen: Sie bekommt ihren Namen gar nicht erst
            if waiting.iter().any(|(_, w, _)| w["op"] == "drop" && w["n"] == v["n"]) {
                if say(&json!({ "r": r, "error": "invalid" })).is_err() {
                    break;
                }
                continue;
            }
        }
        if one(&mut f, r, &v, body.as_deref()).is_err() {
            break;
        }
    }
    f.end();
    0
}
