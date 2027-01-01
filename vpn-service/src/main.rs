//! gc-vpn-service.exe: der Dienst. `--unblock` hebt nur den Kill-Switch auf (Notausgang, als Administrator).

#[cfg(not(windows))]
fn main() {}

#[cfg(windows)]
fn main() {
    if std::env::args().nth(1).as_deref() == Some("--unblock") {
        if let Err(f) = gc_vpn::win::block::off() {
            eprintln!("{} {}", f.0, f.1);
            std::process::exit(1);
        }
        return;
    }
    // nur im Versuch: dasselbe Programm, aber nicht als Dienst
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["--reach", to] => println!("{}", gc_vpn::win::control::connect(to.parse().expect("Adresse")).err().map_or(0, |f| f.1)),
        ["--udp", to] => println!("{}", gc_vpn::win::control::datagram(to.parse().expect("Adresse")).err().map_or(0, |e| e.raw_os_error().unwrap_or(1))),
        ["--folder", dir] => match gc_vpn::win::folder::prepare(dir.as_ref()) {
            Ok(n) => println!("{n}"),
            Err(f) => println!("{} {}", f.0, f.1),
        },
        _ => service::dispatch(),
    }
}

#[cfg(windows)]
mod service {
    use gc_vpn::win::{control::Control, pipe, wide, Failed, SERVICE};
    use std::ffi::c_void;
    use std::sync::{Arc, Mutex, OnceLock};
    use windows::core::{PCWSTR, PWSTR};
    use windows::Win32::Foundation::{ERROR_CALL_NOT_IMPLEMENTED, ERROR_SERVICE_SPECIFIC_ERROR, NO_ERROR};
    use windows::Win32::System::Services::*;
    use windows::Win32::System::Threading::SetEvent;

    static STOP: OnceLock<Arc<pipe::Event>> = OnceLock::new();

    pub fn dispatch() {
        let mut name = wide(SERVICE);
        let table = [SERVICE_TABLE_ENTRYW { lpServiceName: PWSTR(name.as_mut_ptr()), lpServiceProc: Some(service_main) }, SERVICE_TABLE_ENTRYW::default()];
        if let Err(e) = unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) } {
            eprintln!("kein Dienst: {e}");
            std::process::exit(1);
        }
    }

    unsafe extern "system" fn handler(control: u32, _: u32, _: *mut c_void, _: *mut c_void) -> u32 {
        match control {
            SERVICE_CONTROL_INTERROGATE => NO_ERROR.0,
            SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
                if let Some(e) = STOP.get() {
                    let _ = SetEvent(e.0);
                }
                NO_ERROR.0
            }
            _ => ERROR_CALL_NOT_IMPLEMENTED.0,
        }
    }

    unsafe extern "system" fn service_main(_: u32, _: *mut PWSTR) {
        let name = wide(SERVICE);
        let Ok(stop) = pipe::Event::new().map(Arc::new) else { return };
        let _ = STOP.set(stop.clone());
        let Ok(handle) = RegisterServiceCtrlHandlerExW(PCWSTR(name.as_ptr()), Some(handler), None) else { return };
        let report = |state: SERVICE_STATUS_CURRENT_STATE, code: u32| {
            let accepted = if state == SERVICE_RUNNING { SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN } else { 0 };
            let s = SERVICE_STATUS {
                dwServiceType: SERVICE_WIN32_OWN_PROCESS,
                dwCurrentState: state,
                dwControlsAccepted: accepted,
                dwWin32ExitCode: if code == 0 { 0 } else { ERROR_SERVICE_SPECIFIC_ERROR.0 },
                dwServiceSpecificExitCode: code,
                dwCheckPoint: 0,
                dwWaitHint: if state == SERVICE_START_PENDING { 60_000 } else { 0 },
            };
            let _ = SetServiceStatus(handle, &s);
        };
        report(SERVICE_START_PENDING, 0);
        // stellt zuerst den gemerkten Zustand her, dann nimmt er Aufträge an
        let control = Arc::new(Mutex::new(Control::start()));
        report(SERVICE_RUNNING, 0);
        let code = match pipe::run(control, stop) {
            Ok(()) => 0,
            Err(Failed(_, code)) => code,
        };
        report(SERVICE_STOPPED, code);
    }
}
