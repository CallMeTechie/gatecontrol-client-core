//! Die Pipe. Zugelassen: interaktiv angemeldete Konten dieses PCs; sie dürfen lesen und schreiben, aber keine weitere Instanz
//! anlegen. Nicht zugelassen: aus dem Netz, Gäste, Programme mit niedriger Stufe.
//! Jedes Lesen und Schreiben hat eine Zeitgrenze: Wer nichts schickt oder nicht liest, belegt eine Instanz nur kurz.

use super::{caller, failed, log, wide, Failed, Owned, PIPE};
use crate::hub::{refuse, Engine, Hub};
use crate::limits::INSTANCES;
use crate::protocol::{self, Lines, Order, OLDEST, VERSION};
use serde_json::{json, Value};
use std::sync::Arc;
use std::time::{Duration, Instant};
use windows::core::{BOOL, PCWSTR};
use windows::Win32::Foundation::*;
use windows::Win32::Security::Authorization::{ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1};
use windows::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
use windows::Win32::Storage::FileSystem::*;
use windows::Win32::System::Pipes::*;
use windows::Win32::System::Threading::*;
use windows::Win32::System::IO::*;

// 0x12019b: lesen und schreiben ohne FILE_CREATE_PIPE_INSTANCE. ML: darunter weder lesen noch schreiben.
const RIGHTS: &str = "D:P(D;;GA;;;NU)(D;;GA;;;BG)(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x12019b;;;IU)S:(ML;;NWNR;;;ME)";
const READ_MS: u32 = 2000;
/// Auf dem Platz nur zum Trennen: Wer trennen will, tut es gleich
const READ_EXTRA_MS: u32 = 500;
const WRITE_MS: u32 = 2000;
/// So lange wartet das Ende auf Verbindungen
const LAST: Duration = Duration::from_secs(3);
const AGAIN_MS: u32 = 5000;

fn create(first: bool) -> Result<Owned, Failed> {
    let (name, rights) = (wide(PIPE), wide(RIGHTS));
    let mut sd = PSECURITY_DESCRIPTOR::default();
    unsafe { ConvertStringSecurityDescriptorToSecurityDescriptorW(PCWSTR(rights.as_ptr()), SDDL_REVISION_1, &mut sd, None) }.map_err(failed("pipe_rights"))?;
    let sa = SECURITY_ATTRIBUTES { nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32, lpSecurityDescriptor: sd.0, bInheritHandle: BOOL(0) };
    let mode = PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | if first { FILE_FLAG_FIRST_PIPE_INSTANCE } else { Default::default() };
    let kind = PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS;
    let h = unsafe { CreateNamedPipeW(PCWSTR(name.as_ptr()), mode, kind, INSTANCES as u32, 4096, 4096, 0, Some(&sa)) };
    let error = unsafe { GetLastError() };
    unsafe { LocalFree(Some(HLOCAL(sd.0))) };
    if h.is_invalid() {
        return Err(Failed("pipe", error.0));
    }
    Ok(Owned(h))
}

/// Eine Instanz mit dem Ereignis für ihre Vorgänge, und dem für das Ende des Dienstes.
struct Line<'a> {
    pipe: HANDLE,
    event: &'a Owned,
    stop: &'a Owned,
}

impl Line<'_> {
    fn overlapped(&self) -> OVERLAPPED {
        let _ = unsafe { ResetEvent(self.event.0) };
        OVERLAPPED { hEvent: self.event.0, ..Default::default() }
    }

    /// Wartet auf den angefangenen Vorgang; bei Zeitablauf oder Ende des Dienstes bricht es ihn ab und wartet, bis Windows
    /// den Puffer nicht mehr benutzt.
    fn finish(&self, o: &OVERLAPPED, begun: windows::core::Result<()>, ms: u32) -> Option<u32> {
        if let Err(e) = begun {
            if e.code() == ERROR_PIPE_CONNECTED.to_hresult() {
                return Some(0);
            }
            if e.code() != ERROR_IO_PENDING.to_hresult() {
                return None;
            }
        }
        let done = unsafe { WaitForMultipleObjects(&[o.hEvent, self.stop.0], false, ms) } == WAIT_OBJECT_0;
        if !done {
            let _ = unsafe { CancelIoEx(self.pipe, Some(o)) };
        }
        let mut n = 0;
        let r = unsafe { GetOverlappedResult(self.pipe, o, &mut n, true) };
        (done && r.is_ok()).then_some(n)
    }

    fn connected(&self) -> bool {
        let mut o = self.overlapped();
        let begun = unsafe { ConnectNamedPipe(self.pipe, Some(&mut o)) };
        self.finish(&o, begun, INFINITE).is_some()
    }

    fn read(&self, buf: &mut [u8], ms: u32) -> Option<usize> {
        let mut o = self.overlapped();
        let begun = unsafe { ReadFile(self.pipe, Some(buf), None, Some(&mut o)) };
        self.finish(&o, begun, ms).filter(|n| *n > 0).map(|n| n as usize)
    }

    fn say(&self, v: &Value) -> bool {
        let text = format!("{v}\n");
        let mut o = self.overlapped();
        let begun = unsafe { WriteFile(self.pipe, Some(text.as_bytes()), None, Some(&mut o)) };
        self.finish(&o, begun, WRITE_MS).is_some_and(|n| n as usize == text.len())
    }

    /// Die nächste ganze Zeile, höchstens `ms` nach der letzten Antwort, auch wenn sie tröpfelt.
    fn next(&self, lines: &mut Lines, ms: u32) -> Option<Result<Vec<u8>, &'static str>> {
        let until = Instant::now() + Duration::from_millis(ms as u64);
        let mut buf = [0u8; 4096];
        loop {
            if let Some(l) = lines.next_line() {
                return Some(l);
            }
            let left = until.saturating_duration_since(Instant::now()).as_millis() as u32;
            let n = (left > 0).then(|| self.read(&mut buf, left)).flatten()?;
            lines.push(&buf[..n]);
        }
    }

    /// Die letzte Antwort: warten, bis sie gelesen ist (die App schließt dann), sonst verwirft Disconnect sie.
    fn last(&self, v: &Value) {
        let until = Instant::now() + Duration::from_millis(WRITE_MS as u64);
        let mut buf = [0u8; 4096];
        if self.say(v) {
            while let left @ 1.. = until.saturating_duration_since(Instant::now()).as_millis() as u32 {
                if self.read(&mut buf, left).is_none() {
                    return;
                }
            }
        }
    }

    fn serve<E: Engine>(&self, hub: &Hub<E>) {
        let Some(mut place) = hub.limits.enter(&caller::account_to_count(self.pipe)) else { return };
        let mut lines = Lines::default();
        let mut greeted = false;
        while let Some(line) = self.next(&mut lines, if place.only_to_disconnect() { READ_EXTRA_MS } else { READ_MS }) {
            let Some(who) = caller::who(self.pipe) else { return self.last(&refuse("account")) };
            // beim Annehmen ließ sich das Konto vielleicht noch nicht feststellen
            if !place.belongs_to(&who.account) {
                return self.last(&refuse("too_many"));
            }
            let line = match line {
                Ok(l) => l,
                Err(code) => return self.last(&refuse(code)),
            };
            if greeted && place.only_to_disconnect() && protocol::order(&line) != Ok(Order::Disconnect) {
                return self.last(&refuse("too_many"));
            }
            let answer = if greeted {
                match hub.answer(&line, &who, &|| caller::who(self.pipe)) {
                    Ok(v) => v,
                    Err(v) => return self.last(&v),
                }
            } else {
                match protocol::hello(&line) {
                    Ok(v) => json!({ "ok": true, "version": v }),
                    Err(code) => return self.last(&json!({ "ok": false, "code": code, "versions": [OLDEST, VERSION] })),
                }
            };
            greeted = true;
            if !self.say(&answer) {
                return;
            }
        }
    }
}

fn stopped(stop: &Owned, ms: u32) -> bool {
    unsafe { WaitForSingleObject(stop.0, ms) == WAIT_OBJECT_0 }
}

fn work<E: Engine>(pipe: Owned, hub: &Hub<E>, stop: &Owned) {
    let Ok(event) = Owned::event() else { return };
    let line = Line { pipe: pipe.0, event: &event, stop };
    while !stopped(stop, 0) {
        let came = line.connected();
        if came {
            line.serve(hub);
        }
        let _ = unsafe { DisconnectNamedPipe(pipe.0) };
        if !came && stopped(stop, 100) {
            return;
        }
    }
}

/// Bis `stop`. Lässt sich die Pipe nicht anlegen, läuft der Dienst ohne sie weiter und versucht es immer wieder.
pub fn run<E: Engine + 'static>(hub: Arc<Hub<E>>, stop: Arc<Owned>) {
    let mut missing = false;
    while !stopped(&stop, 0) {
        match create(true) {
            Err(f) => {
                if !missing {
                    log::warn("Die Verbindung zur App lässt sich nicht einrichten, der Dienst versucht es weiter", f);
                }
                missing = true;
            }
            Ok(first) => {
                if missing {
                    log::info("Die Verbindung zur App ist eingerichtet");
                }
                missing = false;
                let workers: Vec<_> = std::iter::once(first)
                    .chain((1..INSTANCES).map_while(|_| create(false).ok()))
                    .filter_map(|pipe| {
                        let (hub, stop) = (hub.clone(), stop.clone());
                        std::thread::Builder::new().spawn(move || work(pipe, &hub, &stop)).ok()
                    })
                    .collect();
                // Wer gerade auf den Server wartet, hält das Ende nicht auf: Mit dem Programm endet auch er
                while workers.iter().any(|w| !w.is_finished()) && !stopped(&stop, 200) {}
                let end = Instant::now() + LAST;
                while workers.iter().any(|w| !w.is_finished()) && Instant::now() < end {
                    std::thread::sleep(Duration::from_millis(10));
                }
            }
        }
        if stopped(&stop, AGAIN_MS) {
            return;
        }
    }
}
