//! Nur für die Tests (test/vpn-service.win.test.js): die Gegenseite der App, und was einem Konto nicht zusteht.
//! Jede Zeile der Ausgabe ist JSON.
//!
//!   ask <zeile>…       begrüßen, dann diese Aufträge in einer Verbindung → die Antworten
//!   say <zeile>…       genau diese Zeilen → die Antworten, bis der Dienst schließt
//!   big <bytes>        eine Zeile dieser Länge
//!   half               eine halbe Zeile → nach wie vielen Millisekunden der Dienst schließt
//!   hold <n> <ms>      n Verbindungen, die nichts schicken → wie viele davon kurz danach noch offen sind
//!   busy <n> <ms>      n begrüßte Verbindungen, die immer wieder nach dem Stand fragen → wie viele bis zum Schluss Antwort bekamen
//!   low                mit niedriger Stufe verbinden → Fehlercode
//!   network            Name und Kennwort über stdin: als Anmeldung aus dem Netz verbinden → Fehlercode
//!   open               nur öffnen → Fehlercode
//!   container          dasselbe als abgeschottetes Programm (AppContainer) → Fehlercode
//!   create             selbst eine Instanz der Pipe anlegen → Fehlercode
//!   occupy <ms>        den Namen belegen, solange der Dienst nicht läuft
//!   plant <ordner>     einen Ordner mit einer Datei anlegen → Fehlercode
//!   rescue             die Sperre aufheben, wie der Notausgang → läuft der Dienst wieder?
//!   adapter            ein Adapter wie der einer älteren App, bis stdin endet → "up" oder ein Fehlercode
//!   meddle <ordner>    hineinsehen, hineinschreiben, umbenennen, löschen → Fehlercodes

#[cfg(not(windows))]
fn main() {}

#[cfg(windows)]
fn main() {
    let a: Vec<String> = std::env::args().skip(1).collect();
    let (what, rest) = a.split_first().expect("was?");
    let ms = |i: usize| rest[i].parse::<u64>().unwrap();
    match what.as_str() {
        "ask" => win::ask(rest),
        "say" => win::say(rest),
        "big" => win::say(&["x".repeat(ms(0) as usize)]),
        "half" => win::half(),
        "hold" => win::hold(ms(0), ms(1)),
        "busy" => win::busy(ms(0), ms(1)),
        "low" => win::low(),
        "network" => win::network(),
        "open" => win::just_open(),
        "container" => win::container(),
        "create" => win::create(),
        "occupy" => win::occupy(ms(0)),
        "plant" => win::plant(&rest[0]),
        "meddle" => win::meddle(&rest[0]),
        "rescue" => win::rescue(),
        "adapter" => win::adapter(),
        _ => std::process::exit(2),
    }
}

#[cfg(windows)]
mod win {
    use gc_vpn::win::{wide, Owned, PIPE, SERVICE};
    use serde_json::json;
    use std::fs::{File, OpenOptions};
    use std::io::{self, BufRead, BufReader, Read, Write};
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::AsRawHandle;
    use std::time::{Duration, Instant};
    use windows::core::{PCWSTR, PWSTR};
    use windows::Win32::Foundation::*;
    use windows::Win32::Security::Isolation::*;
    use windows::Win32::Security::*;
    use windows::Win32::Storage::FileSystem::*;
    use windows::Win32::System::Pipes::*;
    use windows::Win32::System::Services::*;
    use windows::Win32::System::SystemServices::SE_GROUP_INTEGRITY;
    use windows::Win32::System::Threading::*;

    fn once() -> io::Result<File> {
        OpenOptions::new().access_mode(0x12019b).security_qos_flags(SECURITY_IDENTIFICATION.0).open(PIPE)
    }

    pub fn plant(dir: &str) {
        println!(
            "{}",
            code(std::fs::create_dir(dir).and_then(|()| std::fs::write(format!(r"{dir}\state.json"), r#"{"server":"https://somebody.example.com"}"#)))
        );
    }

    pub fn rescue() {
        match gc_vpn::win::rescue::run() {
            Ok(runs) => println!("{}", json!({ "open": true, "runs": runs })),
            Err(f) => println!("{}", json!({ "open": false, "step": f.0, "code": f.1 })),
        }
    }

    pub fn adapter() {
        // Richtet Windows gerade noch den Adapter des Dienstes ein, lehnt es einen zweiten mit ERROR_TRANSACTIONAL_CONFLICT ab. Die App
        // versucht es dann nach einem Moment wieder; hier ebenso, und nur dabei.
        const CONFLICT: u32 = 6800;
        let mut tries = 0;
        let r = loop {
            let r = gc_vpn::win::tunnel::like_the_app(|| {
                println!("\"up\"");
                let _ = io::stdin().read_to_end(&mut Vec::new());
            });
            tries += 1;
            if r != Err(CONFLICT) || tries == 20 {
                break r;
            }
            eprintln!("adapter: {CONFLICT}, again");
            std::thread::sleep(Duration::from_millis(500));
        };
        if let Err(code) = r {
            println!("{code}");
        }
    }

    pub fn meddle(dir: &str) {
        let all = [
            code(std::fs::read_dir(dir)),
            code(std::fs::read(format!(r"{dir}\state.json"))),
            code(std::fs::write(format!(r"{dir}\state.json"), "{}")),
            code(std::fs::write(format!(r"{dir}\state.json.new"), "{}")),
            code(std::fs::rename(dir, format!("{dir}.x"))),
            code(std::fs::remove_dir_all(dir)),
        ];
        println!("{}", json!(all));
    }

    fn open() -> io::Result<File> {
        let until = Instant::now() + Duration::from_secs(10);
        loop {
            match once() {
                Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY.0 as i32) && Instant::now() < until => std::thread::sleep(Duration::from_millis(20)),
                r => return r,
            }
        }
    }

    fn code<T>(r: io::Result<T>) -> i32 {
        r.err().map_or(0, |e| e.raw_os_error().unwrap_or(-1))
    }

    /// Am anderen Ende ist der Prozess, den die Dienstverwaltung nennt, und der Dienst läuft als System.
    fn is_the_service(pipe: &File) -> windows::core::Result<bool> {
        let name = wide(SERVICE);
        let (mut pid, mut n) = (0u32, 0u32);
        unsafe {
            GetNamedPipeServerProcessId(HANDLE(pipe.as_raw_handle()), &mut pid)?;
            let m = OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT)?;
            let s = OpenServiceW(m, PCWSTR(name.as_ptr()), SERVICE_QUERY_STATUS | SERVICE_QUERY_CONFIG)?;
            let mut st = SERVICE_STATUS_PROCESS::default();
            let bytes = std::slice::from_raw_parts_mut((&raw mut st).cast::<u8>(), std::mem::size_of_val(&st));
            QueryServiceStatusEx(s, SC_STATUS_PROCESS_INFO, Some(bytes), &mut n)?;
            let mut buf = [0u64; 1024];
            let config = buf.as_mut_ptr().cast::<QUERY_SERVICE_CONFIGW>();
            QueryServiceConfigW(s, Some(config), std::mem::size_of_val(&buf) as u32, &mut n)?;
            let account = PWSTR((*config).lpServiceStartName.0).to_string().unwrap_or_default();
            Ok(pid != 0 && pid == st.dwProcessId && account.eq_ignore_ascii_case("LocalSystem"))
        }
    }

    pub fn ask(lines: &[String]) {
        let pipe = open().expect("open");
        assert!(is_the_service(&pipe).expect("service"), "nicht der Dienst");
        let all: Vec<String> = std::iter::once(r#"{"hello":1}"#.to_string()).chain(lines.iter().cloned()).collect();
        talk(pipe, &all);
    }

    pub fn say(lines: &[String]) {
        talk(open().expect("open"), lines);
    }

    fn talk(pipe: File, lines: &[String]) {
        let mut answers = BufReader::new(pipe.try_clone().unwrap());
        let mut pipe = pipe;
        for l in lines {
            let sent = pipe.write_all(format!("{l}\n").as_bytes());
            let mut a = String::new();
            match answers.read_line(&mut a) {
                Ok(n) if n > 0 => print!("{a}"),
                _ => return println!("{}", json!({ "closed": true, "sent": sent.is_ok() })),
            }
        }
    }

    pub fn half() {
        let mut pipe = open().expect("open");
        let t = Instant::now();
        pipe.write_all(br#"{"hello""#).unwrap();
        let _ = pipe.read(&mut [0u8; 64]);
        println!("{}", t.elapsed().as_millis());
    }

    pub fn hold(n: u64, ms: u64) {
        let pipes: Vec<File> = (0..n).filter_map(|_| once().ok()).collect();
        std::thread::sleep(Duration::from_millis(500));
        let open = pipes.iter().filter(|p| unsafe { PeekNamedPipe(HANDLE(p.as_raw_handle()), None, 0, None, None, None) }.is_ok()).count();
        println!("{}", json!({ "opened": pipes.len(), "open": open }));
        // und immer wieder neue
        let until = Instant::now() + Duration::from_millis(ms);
        while Instant::now() < until {
            let _more: Vec<File> = (0..n).filter_map(|_| once().ok()).collect();
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    pub fn busy(n: u64, ms: u64) {
        let until = Instant::now() + Duration::from_millis(ms);
        let all: Vec<_> = (0..n)
            .map(|_| {
                std::thread::spawn(move || {
                    let mut pipe = open().expect("open");
                    let mut answers = BufReader::new(pipe.try_clone().unwrap());
                    let mut ask = |line: &str| {
                        let mut a = String::new();
                        pipe.write_all(line.as_bytes()).is_ok() && matches!(answers.read_line(&mut a), Ok(1..)) && a.contains("\"ok\":true")
                    };
                    let mut ok = ask("{\"hello\":1}\n");
                    while ok && Instant::now() < until {
                        std::thread::sleep(Duration::from_millis(1000));
                        ok = ask("{\"order\":\"status\"}\n");
                    }
                    ok
                })
            })
            .collect();
        println!("{}", all.into_iter().filter_map(|t| t.join().ok()).filter(|ok| *ok).count());
    }

    fn as_token(t: &Owned) -> i32 {
        unsafe { ImpersonateLoggedOnUser(t.0) }.expect("impersonate");
        let r = code(once());
        unsafe { RevertToSelf() }.unwrap();
        r
    }

    pub fn low() {
        unsafe {
            let mut mine = HANDLE::default();
            OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE | TOKEN_QUERY, &mut mine).unwrap();
            let mut t = HANDLE::default();
            let access = TOKEN_QUERY | TOKEN_IMPERSONATE | TOKEN_ADJUST_DEFAULT | TOKEN_DUPLICATE;
            DuplicateTokenEx(mine, access, None, SecurityImpersonation, TokenImpersonation, &mut t).unwrap();
            let t = Owned(t);
            println!("{}", json!({ "medium": as_token(&t) }));
            let mut sid = [0u64; 9];
            let mut n = std::mem::size_of_val(&sid) as u32;
            let p = PSID(sid.as_mut_ptr().cast());
            CreateWellKnownSid(WinLowLabelSid, None, Some(p), &mut n).unwrap();
            let label = TOKEN_MANDATORY_LABEL { Label: SID_AND_ATTRIBUTES { Sid: p, Attributes: SE_GROUP_INTEGRITY as u32 } };
            SetTokenInformation(t.0, TokenIntegrityLevel, (&raw const label).cast(), std::mem::size_of_val(&label) as u32 + n).unwrap();
            println!("{}", json!({ "low": as_token(&t) }));
        }
    }

    pub fn network() {
        let mut lines = io::stdin().lines();
        let (name, password) = (wide(lines.next().unwrap().unwrap().trim()), wide(lines.next().unwrap().unwrap().trim()));
        let here = wide(".");
        let mut t = HANDLE::default();
        unsafe {
            LogonUserW(PCWSTR(name.as_ptr()), PCWSTR(here.as_ptr()), PCWSTR(password.as_ptr()), LOGON32_LOGON_NETWORK, LOGON32_PROVIDER_DEFAULT, &mut t)
                .expect("logon");
        }
        println!("{}", as_token(&Owned(t)));
    }

    pub fn just_open() {
        let c = code(open());
        // gestartet von `container`: nur als Ergebnis, sonst stünde es zweimal da
        if std::env::args().nth(2).is_some() {
            std::process::exit(c);
        }
        println!("{c}");
    }

    pub fn container() {
        let name = wide("GateControl.Vpn.Test");
        let exe = wide(std::env::current_exe().unwrap());
        let mut line = wide(format!("\"{}\" open code", std::env::current_exe().unwrap().display()));
        let c = unsafe {
            let sid = CreateAppContainerProfile(PCWSTR(name.as_ptr()), PCWSTR(name.as_ptr()), PCWSTR(name.as_ptr()), None)
                .or_else(|_| DeriveAppContainerSidFromAppContainerName(PCWSTR(name.as_ptr())))
                .expect("profile");
            let caps = SECURITY_CAPABILITIES { AppContainerSid: sid, ..Default::default() };
            let mut n = 0usize;
            let _ = InitializeProcThreadAttributeList(None, 1, None, &mut n);
            let mut buf = vec![0u64; n.div_ceil(8)];
            let list = LPPROC_THREAD_ATTRIBUTE_LIST(buf.as_mut_ptr().cast());
            InitializeProcThreadAttributeList(Some(list), 1, None, &mut n).unwrap();
            let what = PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES as usize;
            UpdateProcThreadAttribute(list, 0, what, Some((&raw const caps).cast()), std::mem::size_of_val(&caps), None, None).unwrap();
            let mut si = STARTUPINFOEXW { lpAttributeList: list, ..Default::default() };
            si.StartupInfo.cb = std::mem::size_of_val(&si) as u32;
            let mut pi = PROCESS_INFORMATION::default();
            CreateProcessW(
                PCWSTR(exe.as_ptr()),
                Some(PWSTR(line.as_mut_ptr())),
                None,
                None,
                false,
                EXTENDED_STARTUPINFO_PRESENT,
                None,
                None,
                &si.StartupInfo,
                &mut pi,
            )
            .expect("start");
            let (process, _thread) = (Owned(pi.hProcess), Owned(pi.hThread));
            assert!(WaitForSingleObject(process.0, 30_000) == WAIT_OBJECT_0);
            let mut c = 0u32;
            GetExitCodeProcess(process.0, &mut c).unwrap();
            let _ = DeleteAppContainerProfile(PCWSTR(name.as_ptr()));
            c
        };
        println!("{c}");
    }

    fn instance() -> HANDLE {
        let name = wide(PIPE);
        unsafe { CreateNamedPipeW(PCWSTR(name.as_ptr()), PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, 0, 0, 0, None) }
    }

    pub fn create() {
        let h = instance();
        println!("{}", if h.is_invalid() { unsafe { GetLastError() }.0 } else { 0 });
    }

    pub fn occupy(ms: u64) {
        let h = Owned(instance());
        assert!(!h.0.is_invalid(), "{:?}", unsafe { GetLastError() });
        println!("true");
        io::stdout().flush().unwrap();
        std::thread::sleep(Duration::from_millis(ms));
    }
}
