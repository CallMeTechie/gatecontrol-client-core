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
    use gc_vpn::access::Access;
    use gc_vpn::device::Device;
    use gc_vpn::hub::Hub;
    use gc_vpn::reach::Reach;
    use gc_vpn::route::Ledger;
    use gc_vpn::store::{Kept, Leads, Store};
    use gc_vpn::win::http::Web;
    use gc_vpn::win::tunnel::Wg;
    use gc_vpn::win::{block, folder, log, pipe, wide, Failed, Owned, SERVICE};
    use std::ffi::c_void;
    use std::sync::atomic::{AtomicPtr, Ordering};
    use std::sync::{Arc, OnceLock};
    use windows::core::{PCWSTR, PWSTR};
    use windows::Win32::Foundation::{ERROR_CALL_NOT_IMPLEMENTED, NO_ERROR};
    use windows::Win32::System::Services::*;
    use windows::Win32::System::Threading::SetEvent;

    type Whole = Arc<Hub<Device<Web, Wg>>>;
    static STOP: OnceLock<(Whole, Arc<Owned>)> = OnceLock::new();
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
                    hub.engine.end();
                    let _ = unsafe { SetEvent(e.0) };
                }
                NO_ERROR.0
            }
            _ => ERROR_CALL_NOT_IMPLEMENTED.0,
        }
    }

    /// Der geschützte Ordner und was darin steht. Stimmt etwas nicht, läuft der Dienst trotzdem, nur ohne VPN.
    fn open(anew: bool, reach: &Arc<Reach>) -> Result<Access<Web>, &'static str> {
        let (dir, moved) = folder::place().and_then(|d| folder::prepare(&d).map(|n| (d, n > 0))).map_err(|f| {
            log::warn("Der geschützte Ordner ließ sich nicht anlegen", f);
            "folder"
        })?;
        let store = Store::new(&dir);
        if moved {
            log::info("An der Stelle des geschützten Ordners lag etwas mit anderen Rechten. Es liegt jetzt daneben.");
            // Steht eine Sperre des Dienstes, hat er das VPN geführt. Das bleibt so, sonst ginge sie jetzt auf.
            if block::is_on() == Ok(true) {
                store.set_lead(Leads::Service).map_err(|_| "store")?;
            }
            store.save(&Kept { moved, ..Kept::default() }).map_err(|_| "store")?;
        }
        let kept = match store.load() {
            Ok(k) => k,
            Err(_) if anew => store.set_aside().map_err(|_| "store")?,
            Err(b) => {
                log::warn("Was der Dienst sich gemerkt hat, ist nicht zu lesen", Failed("store", b as u32));
                return Err("store");
            }
        };
        let web = Web::new(reach.clone()).map_err(|f| {
            log::warn("Der Server lässt sich nicht fragen", f);
            "network"
        })?;
        Ok(Access::new(web, store, kept))
    }

    unsafe extern "system" fn service_main(_: u32, _: *mut PWSTR) {
        let name = wide(SERVICE);
        let Ok(stop) = Owned::event().map(Arc::new) else { return };
        let reach = Arc::new(Reach::default());
        let r = reach.clone();
        let ledger = Arc::new(Ledger::default());
        let hub = Arc::new(Hub::new(Device::new(Box::new(move |anew| open(anew, &r)), Wg::new(ledger.clone()), reach, ledger)));
        let _ = STOP.set((hub.clone(), stop.clone()));
        let Ok(handle) = (unsafe { RegisterServiceCtrlHandlerExW(PCWSTR(name.as_ptr()), Some(handler), None) }) else { return };
        STATUS.store(handle.0, Ordering::SeqCst);
        report(SERVICE_RUNNING);
        // Ein Abruf kann noch laufen, wenn der Dienst endet: Gespeichert wird immer ganz oder gar nicht
        let h = hub.clone();
        std::thread::spawn(move || h.engine.watch());
        let h = hub.clone();
        let (gone, wait) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            h.engine.hold();
            let _ = gone.send(());
        });
        pipe::run(hub, stop);
        // der Adapter verschwände auch mit dem Prozess, die eigene Route zum Server nicht
        let _ = wait.recv_timeout(std::time::Duration::from_secs(10));
        report(SERVICE_STOPPED);
    }
}
