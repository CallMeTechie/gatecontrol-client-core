//! Die Pipe. Zugelassen: interaktiv angemeldete Konten dieses PCs. Nicht: aus dem Netz, Gäste. Wer zugelassen ist, darf keine
//! weitere Instanz der Pipe anlegen (sonst könnte ein Programm sich als Dienst ausgeben).
//! Je Verbindung ein Auftrag, mit Zeitgrenzen: Wer nichts schickt oder nicht liest, belegt eine Instanz nur kurz.

use super::control::Control;
use super::{failed, wide, Failed, PIPE};
use crate::limit::Limit;
use crate::orders::{self, MAX};
use serde_json::json;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use windows::core::{BOOL, PCWSTR, PWSTR};
use windows::Win32::Foundation::*;
use windows::Win32::Security::Authorization::*;
use windows::Win32::Security::*;
use windows::Win32::Storage::FileSystem::*;
use windows::Win32::System::Pipes::*;
use windows::Win32::System::Threading::*;
use windows::Win32::System::IO::*;

// 0x12019b: lesen und schreiben ohne FILE_CREATE_PIPE_INSTANCE. OW: das Konto des Dienstes, auch wenn es nicht SYSTEM ist.
// WR: derselbe Dienst mit eingeschränkter SID; für sich allein gibt es niemandem etwas.
const RIGHTS: &str = "D:P(D;;GA;;;NU)(D;;GA;;;BG)(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;OW)(A;;GA;;;WR)(A;;0x12019b;;;IU)";
pub const INSTANCES: u32 = 4;
const READ_MS: u32 = 3000;
const ANSWER_MS: u32 = 2000;

pub struct Event(pub HANDLE);
// SAFETY: Handles von Ereignissen und Pipes gelten im ganzen Prozess.
unsafe impl Send for Event {}
unsafe impl Sync for Event {}

impl Event {
    pub fn new() -> Result<Event, Failed> {
        unsafe { CreateEventW(None, true, false, PCWSTR::null()) }.map(Event).map_err(failed("event"))
    }
}

impl Drop for Event {
    fn drop(&mut self) {
        let _ = unsafe { CloseHandle(self.0) };
    }
}

fn create(first: bool) -> Result<Event, Failed> {
    let (name, rights) = (wide(PIPE), wide(RIGHTS));
    let mut sd = PSECURITY_DESCRIPTOR::default();
    unsafe { ConvertStringSecurityDescriptorToSecurityDescriptorW(PCWSTR(rights.as_ptr()), SDDL_REVISION_1, &mut sd, None) }.map_err(failed("pipe_rights"))?;
    let sa = SECURITY_ATTRIBUTES { nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32, lpSecurityDescriptor: sd.0, bInheritHandle: BOOL(0) };
    let mode = PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | if first { FILE_FLAG_FIRST_PIPE_INSTANCE } else { Default::default() };
    let kind = PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS;
    let h = unsafe { CreateNamedPipeW(PCWSTR(name.as_ptr()), mode, kind, INSTANCES, 4096, 4096, 0, Some(&sa)) };
    let error = unsafe { GetLastError() };
    unsafe { LocalFree(Some(HLOCAL(sd.0))) };
    if h.is_invalid() {
        return Err(Failed("pipe", error.0));
    }
    Ok(Event(h))
}

/// Wartet auf den angefangenen Vorgang; bei Zeitablauf oder Ende des Dienstes bricht es ihn ab und wartet, bis Windows den
/// Puffer nicht mehr benutzt.
fn finish(pipe: HANDLE, o: &OVERLAPPED, begun: windows::core::Result<()>, stop: &Event, ms: u32) -> Option<u32> {
    if let Err(e) = begun {
        let code = e.code();
        if code == ERROR_PIPE_CONNECTED.to_hresult() {
            return Some(0);
        }
        if code != ERROR_IO_PENDING.to_hresult() {
            return None;
        }
    }
    let done = unsafe { WaitForMultipleObjects(&[o.hEvent, stop.0], false, ms) } == WAIT_OBJECT_0;
    if !done {
        let _ = unsafe { CancelIoEx(pipe, Some(o)) };
    }
    let mut n = 0;
    let r = unsafe { GetOverlappedResult(pipe, o, &mut n, true) };
    (done && r.is_ok()).then_some(n)
}

fn overlapped(e: &Event) -> OVERLAPPED {
    let _ = unsafe { ResetEvent(e.0) };
    OVERLAPPED { hEvent: e.0, ..Default::default() }
}

fn read(pipe: HANDLE, event: &Event, stop: &Event, buf: &mut [u8], ms: u32) -> Option<usize> {
    let mut o = overlapped(event);
    let begun = unsafe { ReadFile(pipe, Some(buf), None, Some(&mut o)) };
    finish(pipe, &o, begun, stop, ms).filter(|n| *n > 0).map(|n| n as usize)
}

/// Das Konto am anderen Ende (SID als Text), nur für die Obergrenze.
fn account(pipe: HANDLE) -> Option<String> {
    unsafe { ImpersonateNamedPipeClient(pipe) }.ok()?;
    let mut token = HANDLE::default();
    let opened = unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, true, &mut token) };
    if unsafe { RevertToSelf() }.is_err() {
        // nie mit fremdem Token weiterarbeiten
        std::process::abort();
    }
    opened.ok()?;
    let token = Event(token);
    let mut buf = [0u64; 32];
    let mut n = 0;
    unsafe { GetTokenInformation(token.0, TokenUser, Some(buf.as_mut_ptr().cast()), std::mem::size_of_val(&buf) as u32, &mut n) }.ok()?;
    let user = unsafe { &*(buf.as_ptr() as *const TOKEN_USER) };
    let mut text = PWSTR::null();
    unsafe { ConvertSidToStringSidW(user.User.Sid, &mut text) }.ok()?;
    let s = unsafe { text.to_string() }.ok();
    unsafe { LocalFree(Some(HLOCAL(text.0.cast()))) };
    s
}

fn serve(pipe: HANDLE, event: &Event, stop: &Event, control: &Mutex<Control>, limit: &Mutex<Limit>) {
    let until = Instant::now() + Duration::from_millis(READ_MS as u64);
    let mut line = Vec::new();
    let mut buf = [0u8; 512];
    let parsed = loop {
        let left = until.saturating_duration_since(Instant::now()).as_millis() as u32;
        if left == 0 {
            return;
        }
        let Some(n) = read(pipe, event, stop, &mut buf, left) else { return };
        line.extend_from_slice(&buf[..n]);
        if let Some(end) = line.iter().position(|b| *b == b'\n') {
            break orders::parse(&line[..end]);
        }
        if line.len() > MAX {
            break Err("too_long");
        }
    };
    let refuse = |why: &str| json!({ "ok": false, "refused": why });
    let answer = match parsed {
        Err(why) => refuse(why),
        Ok(order) if order.changes() => match account(pipe) {
            None => refuse("account"),
            Some(a) if !limit.lock().unwrap().allow(&a, Instant::now()) => refuse("too_many"),
            Some(_) => control.lock().unwrap().answer(order),
        },
        Ok(order) => control.lock().unwrap().answer(order),
    };
    let text = format!("{answer}\n");
    let mut o = overlapped(event);
    let begun = unsafe { WriteFile(pipe, Some(text.as_bytes()), None, Some(&mut o)) };
    if finish(pipe, &o, begun, stop, ANSWER_MS).is_some() {
        // bis die App gelesen und geschlossen hat, sonst verwirft Disconnect die Antwort
        while Instant::now() < until + Duration::from_millis(ANSWER_MS as u64) && read(pipe, event, stop, &mut buf, ANSWER_MS).is_some() {}
    }
}

/// Bis `stop`. Ist der Name der Pipe schon vergeben, startet der Dienst nicht.
pub fn run(control: Arc<Mutex<Control>>, stop: Arc<Event>) -> Result<(), Failed> {
    let mut pipes = vec![create(true)?];
    for _ in 1..INSTANCES {
        pipes.push(create(false)?);
    }
    let limit = Arc::new(Mutex::new(Limit::default()));
    let workers: Vec<_> = pipes
        .into_iter()
        .map(|pipe| {
            let (control, stop, limit) = (control.clone(), stop.clone(), limit.clone());
            std::thread::spawn(move || {
                let pipe = pipe;
                let Ok(event) = Event::new() else { return };
                while unsafe { WaitForSingleObject(stop.0, 0) } != WAIT_OBJECT_0 {
                    let mut o = overlapped(&event);
                    let begun = unsafe { ConnectNamedPipe(pipe.0, Some(&mut o)) };
                    if finish(pipe.0, &o, begun, &stop, INFINITE).is_some() {
                        serve(pipe.0, &event, &stop, &control, &limit);
                    }
                    let _ = unsafe { DisconnectNamedPipe(pipe.0) };
                }
            })
        })
        .collect();
    for w in workers {
        let _ = w.join();
    }
    Ok(())
}
