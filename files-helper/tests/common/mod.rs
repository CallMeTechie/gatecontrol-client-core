//! Der Client in klein: Rahmen schreiben und lesen (PROTOCOL.md).
#![allow(dead_code)]

use serde_json::{json, Value};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

pub struct Client {
    pub child: Child,
    pub i: Option<ChildStdin>,
    pub o: ChildStdout,
    r: u64,
}

impl Client {
    pub fn start(exe: &Path, args: &[&str], env: &[(&str, &Path)]) -> Client {
        let mut c = Command::new(exe);
        c.args(args).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::inherit());
        for (k, v) in env {
            c.env(k, v);
        }
        let mut child = c.spawn().unwrap();
        let (i, o) = (child.stdin.take(), child.stdout.take().unwrap());
        Client { child, i, o, r: 0 }
    }
    pub fn raw(&mut self, kind: u8, b: &[u8]) {
        let i = self.i.as_mut().unwrap();
        i.write_all(&(b.len() as u32 + 1).to_le_bytes()).unwrap();
        i.write_all(&[kind]).unwrap();
        i.write_all(b).unwrap();
        i.flush().unwrap();
    }
    pub fn frame(&mut self) -> Option<(u8, Vec<u8>)> {
        let mut l = [0u8; 4];
        self.o.read_exact(&mut l).ok()?;
        let mut b = vec![0u8; u32::from_le_bytes(l) as usize];
        self.o.read_exact(&mut b).ok()?;
        let k = b.remove(0);
        Some((k, b))
    }
    pub fn event(&mut self) -> Value {
        self.frame().map(|(_, b)| serde_json::from_slice(&b).unwrap()).unwrap_or(Value::Null)
    }
    /// → (alle Antworten bis zur letzten, Daten)
    pub fn all(&mut self, mut v: Value, body: Option<&[u8]>) -> (Vec<Value>, Vec<u8>) {
        self.r += 1;
        v["r"] = json!(self.r);
        self.raw(b'J', v.to_string().as_bytes());
        if let Some(b) = body {
            self.raw(b'D', b);
        }
        let mut out = Vec::new();
        loop {
            let (k, b) = self.frame().expect("Antwort");
            if k == b'D' {
                assert_eq!(b[..8], self.r.to_le_bytes());
                return (out, b[8..].to_vec());
            }
            let x: Value = serde_json::from_slice(&b).unwrap();
            assert_eq!(x["r"], json!(self.r));
            let more = x["more"] == true || x["alive"] == true;
            out.push(x);
            if !more {
                return (out, vec![]);
            }
        }
    }
    pub fn ask(&mut self, v: Value) -> Value {
        self.all(v, None).0.pop().unwrap_or(Value::Null)
    }
    pub fn choose(&mut self, p: &[&Path]) -> (Vec<Value>, Value) {
        let mut a = self.all(json!({ "op": "choose", "paths": p }), None).0;
        let last = a.pop().unwrap();
        (a.iter().filter_map(|x| x["items"].as_array()).flatten().cloned().collect(), last)
    }
    pub fn save(&mut self, name: &str, data: &[u8]) -> Value {
        let b = self.ask(json!({ "op": "begin" }));
        if b["error"].is_string() {
            return b;
        }
        let w = self.all(json!({ "op": "write", "n": b["n"] }), Some(data)).0.pop().unwrap();
        assert!(w["error"].is_null(), "{w}");
        let mut f = self.ask(json!({ "op": "finish", "n": b["n"], "name": name }));
        f["n"] = b["n"].clone();
        f
    }
    pub fn end(mut self) {
        drop(self.i.take());
        assert!(self.child.wait().unwrap().success());
    }
}

pub fn temp(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!(
        "gcfh-{name}-{}-{:?}",
        std::process::id(),
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
    ));
    std::fs::create_dir_all(&d).unwrap();
    std::fs::canonicalize(d).unwrap()
}
