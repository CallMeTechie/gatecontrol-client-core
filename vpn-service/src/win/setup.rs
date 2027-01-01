//! Was Windows für `setup.rs` tut: Dateien unter „Programme“, die Dienstverwaltung, der Eintrag im Startmenü.

use super::{block, failed, folder, rescue, wide, Failed, PIPE, SERVICE};
use crate::setup::{Number, Place};
use crate::store::{Leads, Memory, Store};
use std::cell::Cell;
use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::windows::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use windows::core::{w, Interface, GUID, PCWSTR, PWSTR};
use windows::Win32::Foundation::*;
use windows::Win32::Security::Cryptography::{BCryptHash, BCRYPT_SHA256_ALG_HANDLE};
use windows::Win32::Storage::FileSystem::SECURITY_IDENTIFICATION;
use windows::Win32::System::Com::*;
use windows::Win32::System::Services::*;
use windows::Win32::UI::Shell::*;

const PLACE: &str = "GateControl VPN";
const EXE: &str = "gc-vpn-service.exe";
const EXIT: &str = "gc-vpn-unblock.exe";
const FILES: [&str; 3] = [EXE, EXIT, "wireguard.dll"];
/// Welche Fassungen sich schon gemeldet haben, mit ihren Prüfsummen; im geschützten Ordner
const GOOD: &str = "versions.json";
const LINK: &str = "GateControl – Internetsperre aufheben.lnk";
/// So lange darf der Dienst bis zur ersten Antwort brauchen
const ANSWERS: Duration = Duration::from_secs(30);

fn known(id: &GUID) -> Result<PathBuf, Failed> {
    unsafe {
        let p = SHGetKnownFolderPath(id, KF_FLAG_DEFAULT, None).map_err(failed("place"))?;
        let s = p.to_string();
        CoTaskMemFree(Some(p.0.cast()));
        s.map(PathBuf::from).map_err(|_| Failed("place", 13))
    }
}

struct Handle(SC_HANDLE);
impl Drop for Handle {
    fn drop(&mut self) {
        let _ = unsafe { CloseServiceHandle(self.0) };
    }
}

fn manager(rights: u32) -> Result<Handle, Failed> {
    unsafe { OpenSCManagerW(None, None, rights) }.map(Handle).map_err(failed("manager"))
}

/// None: Den Dienst gibt es nicht
fn service(rights: u32) -> Result<Option<Handle>, Failed> {
    let (m, name) = (manager(SC_MANAGER_CONNECT)?, wide(SERVICE));
    match unsafe { OpenServiceW(m.0, PCWSTR(name.as_ptr()), rights) } {
        Ok(h) => Ok(Some(Handle(h))),
        Err(e) if e.code() == ERROR_SERVICE_DOES_NOT_EXIST.to_hresult() => Ok(None),
        Err(e) => Err(failed("service")(e)),
    }
}

/// Sein Programm, so wie es in der Dienstverwaltung steht
fn program(s: &Handle) -> Result<PathBuf, Failed> {
    let mut b = [0u64; 1024];
    let config = b.as_mut_ptr().cast::<QUERY_SERVICE_CONFIGW>();
    let mut n = 0;
    unsafe {
        QueryServiceConfigW(s.0, Some(config), std::mem::size_of_val(&b) as u32, &mut n).map_err(failed("service_config"))?;
        let path = PWSTR((*config).lpBinaryPathName.0).to_string().map_err(|_| Failed("service_config", 13))?;
        Ok(PathBuf::from(path.trim_matches('"')))
    }
}

fn hash(file: &Path) -> Option<String> {
    let b = fs::read(file).ok()?;
    let mut h = [0u8; 32];
    unsafe { BCryptHash(BCRYPT_SHA256_ALG_HANDLE, None, &b, &mut h) }.is_ok().then(|| h.iter().map(|b| format!("{b:02x}")).collect())
}

/// Der Dienst ist da und antwortet
fn answers() -> bool {
    let Ok(pipe) = fs::OpenOptions::new().access_mode(0x12019b).security_qos_flags(SECURITY_IDENTIFICATION.0).open(PIPE) else { return false };
    let mut line = String::new();
    // er selbst schließt nach 2 Sekunden: Das hängt nie
    (&pipe).write_all(b"{\"hello\":1}\n").is_ok() && BufReader::new(&pipe).read_line(&mut line).is_ok() && line.starts_with("{\"ok\":true")
}

pub struct Pc {
    /// Woher die Dateien kommen: neben diesem Programm
    from: PathBuf,
    place: PathBuf,
    number: Number,
    /// Woran der letzte Schritt scheiterte, mit dem Fehlercode von Windows
    pub last: Cell<Option<Failed>>,
}

impl Pc {
    /// Nur aus „Programme“: Dort kann ein gewöhnliches Konto die Dateien nicht vertauschen. Die portable App hat keinen Dienst.
    pub fn new(number: Number) -> Result<Pc, Failed> {
        let programs = known(&FOLDERID_ProgramFilesX64)?;
        let exe = std::env::current_exe().and_then(fs::canonicalize).map_err(|_| Failed("from", 2))?;
        let from = exe.parent().ok_or(Failed("from", 3))?.to_path_buf();
        let under = fs::canonicalize(&programs).map_err(|_| Failed("from", 3))?;
        if !from.starts_with(&under) || from == under {
            return Err(Failed("from", 5));
        }
        Ok(Pc { from, place: programs.join(PLACE), number, last: Cell::new(None) })
    }

    fn dir(&self, n: Number) -> PathBuf {
        self.place.join(n.to_string())
    }
    fn number_of(&self, exe: &Path) -> Option<Number> {
        let dir = exe.parent()?;
        (dir.parent()? == self.place).then(|| dir.file_name()?.to_str()?.parse().ok()).flatten()
    }
    fn told<T>(&self, r: Result<T, Failed>) -> Result<T, &'static str> {
        r.map_err(|f| {
            self.last.set(Some(f));
            f.0
        })
    }
    fn there(rights: u32) -> Result<Handle, Failed> {
        service(rights)?.ok_or(Failed("service", ERROR_SERVICE_DOES_NOT_EXIST.0))
    }

    fn marks() -> Option<(PathBuf, BTreeMap<String, Vec<String>>)> {
        let dir = folder::place().ok().filter(|d| folder::is_ours(d))?;
        let file = dir.join(GOOD);
        let all = fs::read(&file).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
        Some((file, all))
    }
    fn hashes(&self, n: Number) -> Option<Vec<String>> {
        FILES.iter().map(|f| hash(&self.dir(n).join(f))).collect()
    }

    fn copy(&self) -> Result<(), Failed> {
        let io = |step| move |e: std::io::Error| Failed(step, e.raw_os_error().unwrap_or(1) as u32);
        let (to, next) = (self.dir(self.number), self.place.join(format!("{}.new", self.number)));
        fs::create_dir_all(&self.place).map_err(io("files"))?;
        for old in [&next, &to] {
            match fs::remove_dir_all(old) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(io("files_old")(e)),
                _ => {}
            }
        }
        fs::create_dir(&next).map_err(io("files"))?;
        for f in FILES {
            fs::copy(self.from.join(f), next.join(f)).map_err(io("files_copy"))?;
            if hash(&self.from.join(f)).is_none_or(|h| Some(h) != hash(&next.join(f))) {
                return Err(Failed("files_differ", 0));
            }
        }
        fs::rename(next, to).map_err(io("files"))
    }

    fn command(&self, n: Number) -> Vec<u16> {
        // in Anführungszeichen: sonst probierte Windows auch C:\Program.exe
        wide(format!("\"{}\"", self.dir(n).join(EXE).display()))
    }

    /// Was über Programm und Konto hinausgeht
    fn details(s: &Handle) -> Result<(), Failed> {
        let set = |info, p: *const std::ffi::c_void| unsafe { ChangeServiceConfig2W(s.0, info, Some(p)) }.map_err(failed("service_details"));
        // ohne sie erkennt die Sperre den Dienst nicht
        let sid = SERVICE_SID_INFO { dwServiceSidType: SERVICE_SID_TYPE_UNRESTRICTED };
        set(SERVICE_CONFIG_SERVICE_SID_INFO, (&raw const sid).cast())?;
        let mut text = wide("Hält das VPN und den Kill-Switch von GateControl.");
        let about = SERVICE_DESCRIPTIONW { lpDescription: PWSTR(text.as_mut_ptr()) };
        set(SERVICE_CONFIG_DESCRIPTION, (&raw const about).cast())?;
        let again = |ms| SC_ACTION { Type: SC_ACTION_RESTART, Delay: ms };
        let mut all = [again(1000), again(5000), again(60_000)];
        let actions = SERVICE_FAILURE_ACTIONSW { dwResetPeriod: 3600, cActions: 3, lpsaActions: all.as_mut_ptr(), ..Default::default() };
        set(SERVICE_CONFIG_FAILURE_ACTIONS, (&raw const actions).cast())?;
        let also = SERVICE_FAILURE_ACTIONS_FLAG { fFailureActionsOnNonCrashFailures: true.into() };
        set(SERVICE_CONFIG_FAILURE_ACTIONS_FLAG, (&raw const also).cast())
    }
}

impl Place for Pc {
    fn service(&self) -> Result<Option<Number>, &'static str> {
        self.told((|| {
            let Some(s) = service(SERVICE_QUERY_CONFIG)? else { return Ok(None) };
            // einer, der woanders liegt, zählt als uralt: Er wird umgestellt
            Ok(Some(self.number_of(&program(&s)?).unwrap_or(0)))
        })())
    }
    fn put(&self) -> Result<(), &'static str> {
        self.told(self.copy())
    }
    fn good(&self, n: Number) -> bool {
        Pc::marks().is_some_and(|(_, all)| all.get(&n.to_string()).is_some_and(|h| Some(h) == self.hashes(n).as_ref()))
    }
    fn mark(&self, n: Number) {
        let (Some((file, mut all)), Some(h)) = (Pc::marks(), self.hashes(n)) else { return };
        all.insert(n.to_string(), h);
        let next = file.with_extension("json.new");
        if serde_json::to_vec(&all).is_ok_and(|b| fs::write(&next, b).is_ok()) {
            let _ = fs::rename(next, file);
        }
    }
    fn all(&self) -> Vec<Number> {
        let names = fs::read_dir(&self.place).into_iter().flatten().flatten().filter_map(|e| e.file_name().into_string().ok());
        names.filter_map(|n| n.parse().ok()).collect()
    }
    fn create(&self, n: Number) -> Result<(), &'static str> {
        self.told((|| {
            let (m, name, title, exe) = (manager(SC_MANAGER_CONNECT | SC_MANAGER_CREATE_SERVICE)?, wide(SERVICE), wide("GateControl VPN"), self.command(n));
            let s = unsafe {
                CreateServiceW(
                    m.0,
                    PCWSTR(name.as_ptr()),
                    PCWSTR(title.as_ptr()),
                    SERVICE_ALL_ACCESS,
                    SERVICE_WIN32_OWN_PROCESS,
                    SERVICE_AUTO_START,
                    SERVICE_ERROR_NORMAL,
                    PCWSTR(exe.as_ptr()),
                    None,
                    None,
                    None,
                    None,
                    None,
                )
            };
            Pc::details(&Handle(s.map_err(failed("service_create"))?))
        })())
    }
    fn point(&self, n: Number) -> Result<(), &'static str> {
        self.told((|| {
            let (s, exe) = (Pc::there(SERVICE_CHANGE_CONFIG | SERVICE_START)?, self.command(n));
            let same = ENUM_SERVICE_TYPE(SERVICE_NO_CHANGE);
            unsafe {
                ChangeServiceConfigW(s.0, same, SERVICE_AUTO_START, SERVICE_ERROR(SERVICE_NO_CHANGE), PCWSTR(exe.as_ptr()), None, None, None, None, None, None)
            }
            .map_err(failed("service_point"))?;
            Pc::details(&s)
        })())
    }
    fn stop(&self) -> Result<(), &'static str> {
        self.told(Pc::there(SERVICE_STOP | SERVICE_QUERY_STATUS).and_then(|s| rescue::stop(s.0)))
    }
    fn start(&self) -> Result<(), &'static str> {
        self.told((|| {
            let s = Pc::there(SERVICE_START | SERVICE_QUERY_STATUS)?;
            match unsafe { StartServiceW(s.0, None) } {
                Err(e) if e.code() != ERROR_SERVICE_ALREADY_RUNNING.to_hresult() => return Err(failed("service_start")(e)),
                _ => {}
            }
            let until = Instant::now() + ANSWERS;
            while !answers() {
                let mut now = SERVICE_STATUS::default();
                unsafe { QueryServiceStatus(s.0, &mut now) }.map_err(failed("service"))?;
                if now.dwCurrentState == SERVICE_STOPPED || Instant::now() > until {
                    return Err(Failed("service_silent", now.dwWin32ExitCode));
                }
                std::thread::sleep(Duration::from_millis(200));
            }
            Ok(())
        })())
    }
    fn delete(&self) -> Result<(), &'static str> {
        const DELETE: u32 = 0x0001_0000;
        self.told(Pc::there(DELETE).and_then(|s| unsafe { DeleteService(s.0) }.map_err(failed("service_delete"))))
    }
    fn let_go(&self) -> Result<(), &'static str> {
        if let Some(s) = folder::place().ok().filter(|d| folder::is_ours(d)).map(|d| Store::new(&d)) {
            let _ = s.remember(&Memory { suspended: true, ..s.memory() });
            let _ = s.set_lead(Leads::App);
        }
        self.told(block::off())
    }
    fn link(&self, n: Option<Number>) -> Result<(), &'static str> {
        self.told((|| {
            let file = known(&FOLDERID_CommonPrograms)?.join(LINK);
            let Some(n) = n else {
                return match fs::remove_file(&file) {
                    Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(Failed("link", e.raw_os_error().unwrap_or(1) as u32)),
                    _ => Ok(()),
                };
            };
            let (exe, about, file) = (wide(self.dir(n).join(EXIT)), wide("Hebt die Internetsperre von GateControl auf"), wide(file));
            unsafe {
                let _ = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
                let l: IShellLinkW = CoCreateInstance(&ShellLink, None, CLSCTX_INPROC_SERVER).map_err(failed("link"))?;
                l.SetPath(PCWSTR(exe.as_ptr())).map_err(failed("link"))?;
                l.SetArguments(w!("")).map_err(failed("link"))?;
                l.SetDescription(PCWSTR(about.as_ptr())).map_err(failed("link"))?;
                l.cast::<IPersistFile>().and_then(|f| f.Save(PCWSTR(file.as_ptr()), true)).map_err(failed("link"))
            }
        })())
    }
    fn drop(&self, n: Number) {
        let _ = fs::remove_dir_all(self.dir(n));
        if let Some((file, mut all)) = Pc::marks() {
            if all.remove(&n.to_string()).is_some() {
                let _ = serde_json::to_vec(&all).map(|b| fs::write(file, b));
            }
        }
    }
    fn forget(&self) -> Result<(), &'static str> {
        let _ = fs::remove_dir_all(&self.place); // auch angefangene Ordner
        self.told((|| {
            let dir = folder::place()?;
            if !folder::is_ours(&dir) {
                return Ok(());
            }
            fs::remove_dir_all(dir).map_err(|e| Failed("folder", e.raw_os_error().unwrap_or(1) as u32))
        })())
    }
}
