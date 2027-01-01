//! gc-vpn-service.exe: der Dienst. Windows startet ihn; er nimmt keine Angaben entgegen.

fn main() {
    if std::env::args().nth(1).as_deref() == Some("--version") {
        println!("gc-vpn-service {}", env!("CARGO_PKG_VERSION"));
    } else {
        #[cfg(windows)]
        service::dispatch();
    }
}

#[cfg(windows)]
mod service {
    use gc_vpn::hub::{Hub, NotSetUp};
    use gc_vpn::store::Store;
    use gc_vpn::win::{folder, log, pipe, wide, Failed, Owned, SERVICE};
    use std::ffi::c_void;
    use std::sync::atomic::{AtomicPtr, Ordering};
    use std::sync::{Arc, OnceLock};
    use windows::core::{PCWSTR, PWSTR};
    use windows::Win32::Foundation::{ERROR_CALL_NOT_IMPLEMENTED, NO_ERROR};
    use windows::Win32::System::Services::*;
    use windows::Win32::System::Threading::SetEvent;

    static STOP: OnceLock<(Arc<Hub<NotSetUp>>, Arc<Owned>)> = OnceLock::new();
    static STATUS: AtomicPtr<c_void> = AtomicPtr::new(std::ptr::null_mut());

    fn report(state: SERVICE_STATUS_CURRENT_STATE) {
        let s = SERVICE_STATUS {
            dwServiceType: SERVICE_WIN32_OWN_PROCESS,
            dwCurrentState: state,
            dwControlsAccepted: if state == SERVICE_RUNNING { SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN } else { 0 },
            dwWaitHint: if state == SERVICE_STOP_PENDING { 20_000 } else { 0 },
            ..Default::default()
        };
        let _ = unsafe { SetServiceStatus(SERVICE_STATUS_HANDLE(STATUS.load(Ordering::SeqCst)), &s) };
    }

    pub fn dispatch() {
        let mut name = wide(SERVICE);
        let table = [SERVICE_TABLE_ENTRYW { lpServiceName: PWSTR(name.as_mut_ptr()), lpServiceProc: Some(service_main) }, SERVICE_TABLE_ENTRYW::default()];
        if let Err(e) = unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) } {
            eprintln!("nur als Dienst: {e}");
            std::process::exit(1);
        }
    }

    unsafe extern "system" fn handler(control: u32, _: u32, _: *mut c_void, _: *mut c_void) -> u32 {
        match control {
            SERVICE_CONTROL_INTERROGATE => NO_ERROR.0,
            SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
                if let Some((hub, e)) = STOP.get() {
                    report(SERVICE_STOP_PENDING);
                    hub.end();
                    let _ = unsafe { SetEvent(e.0) };
                }
                NO_ERROR.0
            }
            _ => ERROR_CALL_NOT_IMPLEMENTED.0,
        }
    }

    /// Der geschützte Ordner und was darin steht. Stimmt etwas nicht, läuft der Dienst trotzdem, nur ohne VPN.
    fn kept() -> Option<&'static str> {
        let dir = match folder::place().and_then(|d| folder::prepare(&d).map(|n| (d, n))) {
            Ok((d, 0)) => d,
            Ok((d, _)) => {
                log::info("An der Stelle des geschützten Ordners lag etwas Fremdes. Es liegt jetzt daneben.");
                d
            }
            Err(f) => {
                log::warn("Der geschützte Ordner ließ sich nicht anlegen", f);
                return Some("folder");
            }
        };
        match Store::new(&dir).load() {
            Ok(_) => None,
            Err(b) => {
                log::warn("Was der Dienst sich gemerkt hat, ist nicht zu lesen", Failed("store", b as u32));
                Some("store")
            }
        }
    }

    unsafe extern "system" fn service_main(_: u32, _: *mut PWSTR) {
        let name = wide(SERVICE);
        let Ok(stop) = Owned::event().map(Arc::new) else { return };
        let hub = Arc::new(Hub::new(NotSetUp { problem: kept() }));
        let _ = STOP.set((hub.clone(), stop.clone()));
        let Ok(handle) = (unsafe { RegisterServiceCtrlHandlerExW(PCWSTR(name.as_ptr()), Some(handler), None) }) else { return };
        STATUS.store(handle.0, Ordering::SeqCst);
        report(SERVICE_RUNNING);
        pipe::run(hub, stop);
        report(SERVICE_STOPPED);
    }
}
