//! `launch`: sich selbst mit den Rechten der angemeldeten Person starten, obwohl der Client erhöht läuft.
//!
//! Weg: Token der Shell (Explorer dieser Sitzung) und `CreateProcessWithTokenW`, wie gc-drive-sync (Pro-Repo,
//! drive-sync/src/win/launch.rs). Geht das nicht, gibt es keinen Ersatz: Der Helfer läuft nie mit mehr Rechten als der Explorer.
//!
//! Dieser Teil läuft erhöht und kommt mit dem Konto der Person in Berührung. Deshalb:
//!   - er liest keine Umgebungsvariablen (Node reicht unter Windows einige durch, z. B. PATH, SYSTEMROOT, TEMP) und kein
//!     Argument außer `launch`, Bibliotheken kommen nur aus dem Systemordner (build.rs, `run`);
//!   - gestartet wird nur die eigene exe, und nur, wenn die Person weder sie noch ihren Ordner ändern darf (`safe_place`).
//!     Das hält das Kind an, nicht den Starter: Eine ausgetauschte exe liefe da schon erhöht und würde nichts prüfen. Ob
//!     die exe an einem sicheren Ort liegt, muss deshalb die App entscheiden, bevor sie ihn startet;
//!   - das Kind bekommt genau stdin und stdout. `CreateProcessWithTokenW` vererbt sonst nichts (tests/launch_windows.rs);
//!   - es entsteht angehalten und läuft erst, wenn Konto und Rechtestufe stimmen;
//!   - es hängt an einem Job und endet mit dem Starter.

use crate::serve::say;
use crate::sys::wide;
use serde_json::json;
use std::path::Path;
use windows::core::{PCWSTR, PWSTR};
use windows::Win32::Foundation::*;
use windows::Win32::Security::Authorization::{GetNamedSecurityInfoW, SE_FILE_OBJECT};
use windows::Win32::Security::*;
use windows::Win32::Storage::FileSystem::*;
use windows::Win32::System::Console::{GetStdHandle, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE};
use windows::Win32::System::JobObjects::*;
use windows::Win32::System::LibraryLoader::{SetDefaultDllDirectories, LOAD_LIBRARY_SEARCH_SYSTEM32};
use windows::Win32::System::RemoteDesktop::ProcessIdToSessionId;
use windows::Win32::System::SystemInformation::GetSystemDirectoryW;
use windows::Win32::System::Threading::*;
use windows::Win32::UI::WindowsAndMessaging::{GetShellWindow, GetWindowThreadProcessId};

const MEDIUM: u32 = 0x2000;
const HIGH: u32 = 0x3000;

struct Owned(HANDLE);
impl Drop for Owned {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

/// Code für den Client und Einzelheiten fürs Protokoll (weder Namen noch Pfade)
type Fail = (&'static str, String);
fn fail(code: &'static str, what: &str, e: impl std::fmt::Display) -> Fail {
    (code, format!("{what}: {e}"))
}

#[derive(Default)]
struct Opts {
    shell_pid: Option<u32>,
    /// als erste Antwort auf die Frage nach dem Explorer; die zweite kommt von Windows
    shell_first: Option<u32>,
    check: bool,
    secret: Option<String>,
    child: Option<String>,
}

fn options(_args: &[String]) -> Opts {
    #[allow(unused_mut)]
    let mut o = Opts::default();
    #[cfg(feature = "test-hooks")]
    {
        let mut i = _args.iter();
        while let Some(a) = i.next() {
            match a.as_str() {
                "--shell-pid" => o.shell_pid = i.next().and_then(|v| v.parse().ok()),
                "--shell-first" => o.shell_first = i.next().and_then(|v| v.parse().ok()),
                "--check" => o.check = true,
                "--secret" => o.secret = i.next().cloned(),
                "--child" => o.child = i.next().cloned(),
                _ => {}
            }
        }
    }
    o
}

// ─── Token ───

struct Token {
    h: Owned,
    user: Vec<u64>, // TOKEN_USER, ausgerichtet
    level: u32,
    /// TokenElevationTypeDefault: kein geteiltes Token, also gibt es keine zweite, niedrigere Stufe
    whole: bool,
    app: bool,
}

fn info(h: HANDLE, class: TOKEN_INFORMATION_CLASS) -> Result<Vec<u64>, Fail> {
    let mut n = 0u32;
    unsafe {
        let _ = GetTokenInformation(h, class, None, 0, &mut n);
        let mut b = vec![0u64; (n as usize).div_ceil(8).max(1)];
        GetTokenInformation(h, class, Some(b.as_mut_ptr() as _), (b.len() * 8) as u32, &mut n).map_err(|e| fail("launch", "token info", e))?;
        Ok(b)
    }
}

impl Token {
    fn of(process: HANDLE, access: TOKEN_ACCESS_MASK) -> Result<Token, Fail> {
        let mut h = HANDLE::default();
        unsafe { OpenProcessToken(process, access, &mut h) }.map_err(|e| fail("launch", "OpenProcessToken", e))?;
        let h = Owned(h);
        let user = info(h.0, TokenUser)?;
        let label = info(h.0, TokenIntegrityLevel)?;
        let level = unsafe {
            let sid = (*(label.as_ptr() as *const TOKEN_MANDATORY_LABEL)).Label.Sid;
            let n = *GetSidSubAuthorityCount(sid);
            *GetSidSubAuthority(sid, n as u32 - 1)
        };
        let kind = info(h.0, TokenElevationType)?;
        let whole = unsafe { *(kind.as_ptr() as *const TOKEN_ELEVATION_TYPE) } == TokenElevationTypeDefault;
        let app = info(h.0, TokenIsAppContainer)?[0] as u32 != 0;
        Ok(Token { h, user, level, whole, app })
    }
    fn sid(&self) -> PSID {
        unsafe { (*(self.user.as_ptr() as *const TOKEN_USER)).User.Sid }
    }
    fn same_user(&self, o: &Token) -> bool {
        unsafe { EqualSid(self.sid(), o.sid()) }.is_ok()
    }
    fn duplicate(&self, kind: TOKEN_TYPE) -> Result<Owned, Fail> {
        let mut h = HANDLE::default();
        let access = if kind == TokenPrimary {
            TOKEN_QUERY | TOKEN_DUPLICATE | TOKEN_ASSIGN_PRIMARY | TOKEN_ADJUST_DEFAULT | TOKEN_ADJUST_SESSIONID
        } else {
            TOKEN_QUERY | TOKEN_IMPERSONATE
        };
        unsafe { DuplicateTokenEx(self.h.0, access, None, SecurityImpersonation, kind, &mut h) }.map_err(|e| fail("launch", "DuplicateTokenEx", e))?;
        Ok(Owned(h))
    }
}

/// Der Explorer der Sitzung, in der das Fenster des Clients steht (nicht der einer anderen angemeldeten Person).
fn shell(o: &Opts) -> Result<Token, Fail> {
    let mut pid = 0u32;
    match o.shell_pid.or(o.shell_first) {
        Some(p) => pid = p,
        None => unsafe {
            let w = GetShellWindow();
            if !w.0.is_null() {
                GetWindowThreadProcessId(w, Some(&mut pid));
            }
        },
    }
    if pid == 0 {
        return Err(("no_shell", "kein Explorer".into()));
    }
    let (mut mine, mut theirs) = (0u32, 0u32);
    unsafe { ProcessIdToSessionId(GetCurrentProcessId(), &mut mine).and_then(|()| ProcessIdToSessionId(pid, &mut theirs)) }
        .map_err(|e| fail("launch", "session", e))?;
    if mine != theirs && o.shell_pid.is_none() {
        return Err(("no_shell", "Explorer einer anderen Sitzung".into()));
    }
    let p = Owned(unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }.map_err(|e| fail("no_access", "OpenProcess", e))?);
    // Endete der Explorer eben, könnte die Nummer schon einem anderen Prozess gehören. Jetzt ist sie festgehalten.
    if o.shell_pid.is_none() {
        let mut again = 0u32;
        unsafe {
            let w = GetShellWindow();
            if !w.0.is_null() {
                GetWindowThreadProcessId(w, Some(&mut again));
            }
        }
        if again != pid {
            return Err(("no_shell", "Explorer hat gewechselt".into()));
        }
    }
    Token::of(p.0, TOKEN_QUERY | TOKEN_DUPLICATE | TOKEN_ASSIGN_PRIMARY).map_err(|(_, e)| ("no_access", e))
}

// ─── Ort der exe ───

/// Welche dieser Rechte hätte das Token an `path`?
fn granted(token: HANDLE, path: &Path, wanted: u32) -> Result<u32, Fail> {
    let w = wide(path);
    let mut sd = PSECURITY_DESCRIPTOR::default();
    unsafe {
        let r = GetNamedSecurityInfoW(
            PCWSTR(w.as_ptr()),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            None,
            None,
            None,
            None,
            &mut sd,
        );
        if r != ERROR_SUCCESS {
            return Err(("not_safe", format!("Rechte nicht lesbar ({})", r.0)));
        }
        let map = GENERIC_MAPPING {
            GenericRead: FILE_GENERIC_READ.0,
            GenericWrite: FILE_GENERIC_WRITE.0,
            GenericExecute: FILE_GENERIC_EXECUTE.0,
            GenericAll: FILE_ALL_ACCESS.0,
        };
        let mut set = vec![0u64; 64];
        let mut len = (set.len() * 8) as u32;
        let (mut got, mut ok) = (0u32, windows::core::BOOL(0));
        const MAXIMUM_ALLOWED: u32 = 0x0200_0000;
        let r = AccessCheck(sd, token, MAXIMUM_ALLOWED, &map, Some(set.as_mut_ptr() as _), &mut len, &mut got, &mut ok);
        let _ = LocalFree(Some(HLOCAL(sd.0)));
        r.map_err(|e| fail("not_safe", "AccessCheck", e))?;
        Ok(if ok.as_bool() { got & wanted } else { 0 })
    }
}

/// Darf die Person die exe ändern, austauschen oder etwas danebenlegen? Dann könnte jedes ihrer Programme bestimmen, was
/// hier mit Administratorrechten startet (portable Fassung).
fn safe_place(exe: &Path, person: HANDLE) -> Result<(), Fail> {
    let own = DELETE.0 | WRITE_DAC.0 | WRITE_OWNER.0;
    let mut at = Some(exe);
    let mut depth = 0;
    while let Some(p) = at {
        let bad = match depth {
            0 => own | FILE_WRITE_DATA.0 | FILE_APPEND_DATA.0,
            1 => own | FILE_ADD_FILE.0 | FILE_DELETE_CHILD.0,
            // im Laufwerk darf jeder Ordner anlegen, das schadet nicht
            _ => own | FILE_DELETE_CHILD.0,
        };
        let got = granted(person, p, bad)?;
        if got != 0 {
            return Err(("not_safe", format!("Ebene {depth}: Rechte {got:#x}")));
        }
        at = p.parent();
        depth += 1;
    }
    Ok(())
}

// ─── Start ───

fn system_dir() -> Result<Vec<u16>, Fail> {
    let mut b = vec![0u16; 300];
    let n = unsafe { GetSystemDirectoryW(Some(&mut b)) } as usize;
    if n == 0 || n >= b.len() {
        return Err(("launch", "Systemordner unbekannt".into()));
    }
    b.truncate(n + 1);
    Ok(b)
}

/// Ein Job, der alles darin beendet, wenn der Starter endet.
fn job() -> Result<Owned, Fail> {
    unsafe {
        let j = Owned(CreateJobObjectW(None, PCWSTR::null()).map_err(|e| fail("launch", "job", e))?);
        let mut l = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        l.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        SetInformationJobObject(j.0, JobObjectExtendedLimitInformation, &l as *const _ as _, std::mem::size_of_val(&l) as u32)
            .map_err(|e| fail("launch", "job", e))?;
        Ok(j)
    }
}

/// Erhöht darf der Explorer nur sein, wenn es für dieses Konto gar keine zweite Stufe gibt (Benutzerkontensteuerung aus):
/// dasselbe Konto wie der Starter, und beide Token ungeteilt.
fn level_ok(level: u32, whole: bool, my_whole: bool, same_user: bool) -> bool {
    level < HIGH || (whole && my_whole && same_user)
}

#[cfg(test)]
#[test]
fn an_elevated_shell_only_without_a_second_level() {
    for n in 0..8 {
        let (whole, mine, same) = (n & 1 != 0, n & 2 != 0, n & 4 != 0);
        assert!(level_ok(MEDIUM, whole, mine, same));
        for level in [HIGH, 0x4000] {
            assert_eq!(level_ok(level, whole, mine, same), n == 7, "{level:#x} {whole} {mine} {same}");
        }
    }
}

fn start(o: &Opts) -> Result<(Owned, Owned), Fail> {
    let me = Token::of(unsafe { GetCurrentProcess() }, TOKEN_QUERY)?;
    let person = shell(o)?;
    if person.app || person.level < MEDIUM {
        return Err(("no_shell", format!("Explorer mit Stufe {:#x}", person.level)));
    }
    let same = me.same_user(&person);
    if !level_ok(person.level, person.whole, me.whole, same) {
        let what =
            format!("Explorer läuft erhöht (Stufe {:#x}, ungeteilt {}, Starter ungeteilt {}, gleiches Konto {same})", person.level, person.whole, me.whole);
        return Err(("elevated_shell", what));
    }
    let exe = std::env::current_exe().and_then(std::fs::canonicalize).map_err(|e| fail("launch", "exe", e))?;
    // Ist der Starter nicht höher als die Person, gewinnt niemand etwas daran
    if me.level > person.level || !me.same_user(&person) || o.check {
        safe_place(&exe, person.duplicate(TokenImpersonation)?.0)?;
    }

    let token = person.duplicate(TokenPrimary)?;
    let (stdin, stdout) = unsafe {
        let i = GetStdHandle(STD_INPUT_HANDLE).map_err(|e| fail("launch", "stdin", e))?;
        let u = GetStdHandle(STD_OUTPUT_HANDLE).map_err(|e| fail("launch", "stdout", e))?;
        for h in [i, u] {
            SetHandleInformation(h, HANDLE_FLAG_INHERIT.0, HANDLE_FLAG_INHERIT).map_err(|e| fail("launch", "handle", e))?;
        }
        (i, u)
    };
    let si = STARTUPINFOW {
        cb: std::mem::size_of::<STARTUPINFOW>() as u32,
        dwFlags: STARTF_USESTDHANDLES,
        hStdInput: stdin,
        hStdOutput: stdout,
        ..Default::default()
    };
    // ohne „\\?\“: damit kommt CreateProcess nicht überall zurecht
    let shown = exe.to_string_lossy().to_string();
    let plain = shown.strip_prefix(r"\\?\").filter(|p| !p.starts_with("UNC")).unwrap_or(&shown);
    let app = wide(Path::new(plain));
    let mut cmd: Vec<u16> = format!("\"{plain}\" {}", o.child.as_deref().unwrap_or("run")).encode_utf16().chain([0]).collect();
    let dir = system_dir()?;
    let job = job()?;
    let mut pi = PROCESS_INFORMATION::default();
    unsafe {
        CreateProcessWithTokenW(
            token.0,
            LOGON_WITH_PROFILE,
            PCWSTR(app.as_ptr()),
            Some(PWSTR(cmd.as_mut_ptr())),
            CREATE_SUSPENDED | CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT,
            None,
            PCWSTR(dir.as_ptr()),
            &si,
            &mut pi,
        )
    }
    .map_err(|e| fail("launch", "CreateProcessWithTokenW", e))?;
    let (process, thread) = (Owned(pi.hProcess), Owned(pi.hThread));
    let checked = (|| {
        let child = Token::of(process.0, TOKEN_QUERY)?;
        if !child.same_user(&person) || child.level != person.level || child.app {
            return Err(("launch", format!("Kind mit falschen Rechten (Stufe {:#x})", child.level)));
        }
        unsafe { AssignProcessToJobObject(job.0, process.0) }.map_err(|e| fail("launch", "job", e))?;
        say(&json!({ "event": "launched", "pid": pi.dwProcessId, "level": child.level, "sameUser": me.same_user(&person) }))
            .map_err(|e| fail("launch", "stdout", e))?;
        if unsafe { ResumeThread(thread.0) } == u32::MAX {
            return Err(("launch", "ResumeThread".into()));
        }
        Ok(())
    })();
    if let Err(e) = checked {
        unsafe {
            let _ = TerminateProcess(process.0, 1);
        }
        return Err(e);
    }
    Ok((process, job))
}

pub fn run(args: &[String]) -> i32 {
    unsafe {
        // auch für alles, was Windows später nachlädt
        if SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32).is_err() {
            return 1;
        }
    }
    let o = options(args);
    #[cfg(feature = "test-hooks")]
    let _secret = o.secret.as_ref().map(|p| {
        use std::os::windows::io::AsRawHandle;
        let f = std::fs::File::open(p).expect("secret");
        unsafe { SetHandleInformation(HANDLE(f.as_raw_handle()), HANDLE_FLAG_INHERIT.0, HANDLE_FLAG_INHERIT) }.expect("inherit");
        f
    });
    let _ = &o.secret;
    #[cfg(feature = "test-hooks")]
    without_debug();
    match start(&o) {
        Ok((process, _job)) => {
            unsafe { WaitForSingleObject(process.0, INFINITE) };
            0
        }
        Err((code, detail)) => {
            let _ = say(&json!({ "event": "error", "code": code, "detail": detail }));
            3
        }
    }
}

/// Tests: SeDebugPrivilege weg, damit sich zeigt, dass der Start ohne es auskommt (auch wenn der Runner es schon hat).
#[cfg(feature = "test-hooks")]
fn without_debug() {
    unsafe {
        let mut h = HANDLE::default();
        OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &mut h).expect("token");
        let h = Owned(h);
        let mut l = LUID::default();
        LookupPrivilegeValueW(PCWSTR::null(), SE_DEBUG_NAME, &mut l).expect("SeDebugPrivilege");
        let p = TOKEN_PRIVILEGES { PrivilegeCount: 1, Privileges: [LUID_AND_ATTRIBUTES { Luid: l, Attributes: SE_PRIVILEGE_REMOVED }] };
        AdjustTokenPrivileges(h.0, false, Some(&p), 0, None, None).expect("AdjustTokenPrivileges");
        assert_eq!(GetLastError(), ERROR_SUCCESS, "SeDebugPrivilege war nicht da");
    }
}

/// Tests: welche Dateien sind im Kind offen?
#[cfg(feature = "test-hooks")]
pub fn print_handles() -> i32 {
    let mut out = Vec::new();
    for n in (4..0x4000usize).step_by(4) {
        let h = HANDLE(n as _);
        if unsafe { GetFileType(h) } != FILE_TYPE_DISK {
            continue;
        }
        let mut b = vec![0u16; 1024];
        let l = unsafe { GetFinalPathNameByHandleW(h, &mut b, FILE_NAME_NORMALIZED) } as usize;
        if l > 0 && l < b.len() {
            out.push(String::from_utf16_lossy(&b[..l]));
        }
    }
    let _ = say(&json!({ "event": "handles", "files": out }));
    0
}
