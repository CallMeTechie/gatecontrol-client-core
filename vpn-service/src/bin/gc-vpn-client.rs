//! Nur für die Tests: die Gegenseite der App und Versuche eines Kontos, dem etwas nicht zusteht.
//!
//!   order <zeile>        ein Auftrag → die Antwort; prüft vorher, dass am anderen Ende der Dienst ist
//!   big <bytes>          eine Zeile dieser Länge
//!   hold <n> <sekunden>  n Verbindungen, die nichts schicken
//!   network              Name und Kennwort über stdin: `status` als Anmeldung aus dem Netz
//!   attempts <ordner>    was dieses Konto am Dienst alles nicht können soll → JSON
//!   driver|delete-driver <wireguard.dll>

#[cfg(not(windows))]
fn main() {}

#[cfg(windows)]
fn main() {
    let a: Vec<String> = std::env::args().skip(1).collect();
    let a: Vec<&str> = a.iter().map(String::as_str).collect();
    match a.as_slice() {
        ["order", line] => win::show(win::ask(line.as_bytes())),
        ["big", n] => win::show(win::ask(&vec![b' '; n.parse().unwrap()])),
        ["hold", n, s] => win::hold(n.parse().unwrap(), s.parse().unwrap()),
        ["network"] => win::network(),
        ["attempts", dir] => win::attempts(dir.as_ref()),
        ["driver", dll] => println!("{}", win::dll(dll).driver()),
        ["delete-driver", dll] => println!("{}", win::dll(dll).delete_driver()),
        _ => std::process::exit(2),
    }
}

#[cfg(windows)]
mod win {
    use gc_vpn::win::{tunnel::Dll, wide, PIPE, SERVICE};
    use serde_json::json;
    use std::fs::{File, OpenOptions};
    use std::io::{self, Read, Write};
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::AsRawHandle;
    use std::path::Path;
    use std::time::Duration;
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::*;
    use windows::Win32::Security::*;
    use windows::Win32::Storage::FileSystem::*;
    use windows::Win32::System::Pipes::*;
    use windows::Win32::System::Services::*;
    use windows::Win32::System::Threading::*;

    const READ_WRITE: u32 = 0x12019b;

    pub fn dll(file: &str) -> Dll {
        Dll::load(file.as_ref()).unwrap_or_else(|f| panic!("{} {}", f.0, f.1))
    }

    fn open() -> io::Result<File> {
        for _ in 0..100 {
            match OpenOptions::new().access_mode(READ_WRITE).security_qos_flags(SECURITY_IDENTIFICATION.0).open(PIPE) {
                Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY.0 as i32) => std::thread::sleep(Duration::from_millis(100)),
                r => return r,
            }
        }
        Err(io::Error::from_raw_os_error(ERROR_PIPE_BUSY.0 as i32))
    }

    fn service(access: u32) -> windows::core::Result<SC_HANDLE> {
        let name = wide(SERVICE);
        unsafe {
            let m = OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT)?;
            OpenServiceW(m, PCWSTR(name.as_ptr()), access)
        }
    }

    /// Die Prozessnummer, die Windows für den Dienst nennt.
    fn service_pid() -> windows::core::Result<u32> {
        let mut s = SERVICE_STATUS_PROCESS::default();
        let mut n = 0;
        let bytes = unsafe { std::slice::from_raw_parts_mut(&mut s as *mut _ as *mut u8, std::mem::size_of_val(&s)) };
        unsafe { QueryServiceStatusEx(service(SERVICE_QUERY_STATUS)?, SC_STATUS_PROCESS_INFO, Some(bytes), &mut n) }?;
        Ok(s.dwProcessId)
    }

    pub fn ask(line: &[u8]) -> io::Result<String> {
        let mut f = open()?;
        let mut pid = 0;
        unsafe { GetNamedPipeServerProcessId(HANDLE(f.as_raw_handle()), &mut pid) }?;
        if pid == 0 || pid != service_pid()? {
            return Err(io::Error::other("nicht der Dienst"));
        }
        f.write_all(line)?;
        f.write_all(b"\n")?;
        let mut out = Vec::new();
        let mut buf = [0u8; 4096];
        while !out.contains(&b'\n') {
            let n = f.read(&mut buf)?;
            if n == 0 {
                break;
            }
            out.extend_from_slice(&buf[..n]);
        }
        Ok(String::from_utf8_lossy(&out).trim().to_string())
    }

    pub fn show(r: io::Result<String>) {
        match r {
            Ok(s) => println!("{s}"),
            Err(e) => println!("{}", json!({ "error": e.raw_os_error(), "text": e.to_string() })),
        }
    }

    pub fn hold(n: usize, seconds: u64) {
        let held: Vec<_> = (0..n).map(|_| open()).collect();
        println!("{}", held.iter().filter(|r| r.is_ok()).count());
        std::thread::sleep(Duration::from_secs(seconds));
    }

    pub fn network() {
        let mut text = String::new();
        io::stdin().read_to_string(&mut text).unwrap();
        let mut lines = text.lines();
        let (user, password) = (wide(lines.next().unwrap()), wide(lines.next().unwrap()));
        let dot = wide(".");
        let mut token = HANDLE::default();
        unsafe {
            LogonUserW(PCWSTR(user.as_ptr()), PCWSTR(dot.as_ptr()), PCWSTR(password.as_ptr()), LOGON32_LOGON_NETWORK, LOGON32_PROVIDER_DEFAULT, &mut token)
                .unwrap();
            ImpersonateLoggedOnUser(token).unwrap();
        }
        let r = open();
        unsafe { RevertToSelf() }.unwrap();
        show(r.map(|_| "\"open\"".into()));
    }

    /// Je Versuch: null (hat geklappt) oder der Fehlercode von Windows.
    pub fn attempts(dir: &Path) {
        let file = |r: io::Result<File>| r.err().map(|e| e.raw_os_error().unwrap_or(-1));
        let win = |r: windows::core::Result<()>| r.err().map(|e| e.code().0 & 0xffff);
        let write = |p: &Path| file(OpenOptions::new().write(true).open(p));
        let instance = {
            let name = wide(PIPE);
            let h = unsafe { CreateNamedPipeW(PCWSTR(name.as_ptr()), PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, 0, 0, 0, None) };
            h.is_invalid().then(|| unsafe { GetLastError() }.0)
        };
        let unblock = gc_vpn::win::block::off().err().map(|f| f.1);
        let process = service_pid().and_then(|pid| unsafe { OpenProcess(PROCESS_TERMINATE, false, pid) }).map(|_| ());
        println!(
            "{}",
            json!({
                "read_config": file(File::open(dir.join("data").join("tunnel.conf"))),
                "read_state": file(File::open(dir.join("data").join("state.json"))),
                "write_exe": write(&dir.join("gc-vpn-service.exe")),
                "write_dll": write(&dir.join("wireguard.dll")),
                "new_file": file(File::create_new(dir.join("version.dll"))),
                "stop_service": win(service(SERVICE_STOP).map(|_| ())),
                "change_service": win(service(SERVICE_CHANGE_CONFIG).map(|_| ())),
                "end_process": win(process),
                "second_pipe": instance,
                "unblock": unblock,
                "service_pid": win(service_pid().map(|_| ())),
            })
        );
    }
}
