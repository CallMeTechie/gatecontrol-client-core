//! Wer am anderen Ende der Pipe ist: aus dem Token, bei jedem Auftrag neu.

use super::Owned;
use crate::rules::Caller;
use windows::core::{BOOL, PWSTR};
use windows::Win32::Foundation::{LocalFree, HANDLE, HLOCAL};
use windows::Win32::Security::Authorization::ConvertSidToStringSidW;
use windows::Win32::Security::*;
use windows::Win32::System::Pipes::{GetNamedPipeClientProcessId, ImpersonateNamedPipeClient};
use windows::Win32::System::RemoteDesktop::*;
use windows::Win32::System::Threading::*;

const MEDIUM: u32 = 0x2000;
const HIGH: u32 = 0x3000;

/// Das Token des Anrufers, nur zum Ansehen.
fn token(pipe: HANDLE) -> Option<Owned> {
    unsafe { ImpersonateNamedPipeClient(pipe) }.ok()?;
    let mut t = HANDLE::default();
    let opened = unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, true, &mut t) };
    if unsafe { RevertToSelf() }.is_err() {
        // nie mit fremdem Token weiterarbeiten
        std::process::abort();
    }
    opened.ok()?;
    Some(Owned(t))
}

fn info(t: &Owned, class: TOKEN_INFORMATION_CLASS) -> Option<Vec<u64>> {
    let mut n = 0u32;
    unsafe {
        let _ = GetTokenInformation(t.0, class, None, 0, &mut n);
        let mut b = vec![0u64; (n as usize).div_ceil(8).max(1)];
        GetTokenInformation(t.0, class, Some(b.as_mut_ptr().cast()), (b.len() * 8) as u32, &mut n).ok()?;
        Some(b)
    }
}

fn number(t: &Owned, class: TOKEN_INFORMATION_CLASS) -> Option<u32> {
    info(t, class).map(|b| b[0] as u32)
}

fn account(t: &Owned) -> Option<String> {
    let user = info(t, TokenUser)?;
    let mut text = PWSTR::null();
    unsafe {
        // SAFETY: Windows hat die Struktur in den Puffer geschrieben, der Zeiger darin führt in denselben Puffer
        let sid = (*user.as_ptr().cast::<TOKEN_USER>()).User.Sid;
        ConvertSidToStringSidW(sid, &mut text).ok()?;
        let s = text.to_string().ok();
        LocalFree(Some(HLOCAL(text.0.cast())));
        s
    }
}

fn level(t: &Owned) -> Option<u32> {
    let label = info(t, TokenIntegrityLevel)?;
    unsafe {
        let sid = (*label.as_ptr().cast::<TOKEN_MANDATORY_LABEL>()).Label.Sid;
        let n = *GetSidSubAuthorityCount(sid);
        (n > 0).then(|| *GetSidSubAuthority(sid, n as u32 - 1))
    }
}

/// Zu den Administratoren gehört das Token nur, wenn die Gruppe darin wirksam ist (bei der Benutzerkontensteuerung: erhöht).
fn in_admins(t: &Owned) -> bool {
    let mut sid = [0u64; 9]; // SECURITY_MAX_SID_SIZE: 68
    let mut n = std::mem::size_of_val(&sid) as u32;
    let p = PSID(sid.as_mut_ptr().cast());
    let mut yes = BOOL(0);
    unsafe {
        CreateWellKnownSid(WinBuiltinAdministratorsSid, None, Some(p), &mut n).is_ok() && CheckTokenMembership(Some(t.0), p, &mut yes).is_ok() && yes.as_bool()
    }
}

/// Sitzt gerade jemand in dieser Sitzung, am Bildschirm oder über Remotedesktop? Sitzung 0 gehört den Diensten.
fn in_use(session: u32) -> bool {
    let mut p = PWSTR::null();
    let mut n = 0u32;
    if session == 0 || unsafe { WTSQuerySessionInformationW(None, session, WTSConnectState, &mut p, &mut n) }.is_err() {
        return false;
    }
    let state = if n as usize >= std::mem::size_of::<i32>() { unsafe { p.0.cast::<i32>().read_unaligned() } } else { -1 };
    unsafe { WTSFreeMemory(p.0.cast()) };
    state == WTSActive.0
}

fn process(pipe: HANDLE) -> Option<Owned> {
    let mut pid = 0u32;
    unsafe {
        GetNamedPipeClientProcessId(pipe, &mut pid).ok()?;
        OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok().map(Owned)
    }
}

/// Nur der Name der Datei, und nur als Hinweis.
fn program(pipe: HANDLE) -> String {
    let name = || {
        let p = process(pipe)?;
        let mut buf = vec![0u16; 32768];
        let mut n = buf.len() as u32;
        unsafe { QueryFullProcessImageNameW(p.0, PROCESS_NAME_WIN32, PWSTR(buf.as_mut_ptr()), &mut n) }.ok()?;
        let all = String::from_utf16_lossy(&buf[..n as usize]);
        Some(all.rsplit('\\').next()?.chars().filter(|c| !c.is_control()).take(80).collect::<String>())
    };
    name().unwrap_or_default()
}

/// None: Wer das ist, ließ sich nicht feststellen, oder ein abgeschottetes Programm. Dann wird abgelehnt.
pub fn who(pipe: HANDLE) -> Option<Caller> {
    let t = token(pipe)?;
    let (level, session) = (level(&t)?, number(&t, TokenSessionId)?);
    if level < MEDIUM || number(&t, TokenIsAppContainer)? != 0 {
        return None;
    }
    Some(Caller { account: account(&t)?, admin: level >= HIGH && in_admins(&t), active: in_use(session), program: program(pipe) })
}

/// Welchem Konto eine neue Verbindung zugerechnet wird, bevor etwas gelesen wurde. Windows gibt das Token dann nicht immer
/// her; der Prozess genügt dafür, denn hier geht es nur ums Zählen.
pub fn account_to_count(pipe: HANDLE) -> String {
    let of_process = || {
        let p = process(pipe)?;
        let mut t = HANDLE::default();
        unsafe { OpenProcessToken(p.0, TOKEN_QUERY, &mut t) }.ok()?;
        Some(Owned(t))
    };
    token(pipe).or_else(of_process).as_ref().and_then(account).unwrap_or_default()
}
