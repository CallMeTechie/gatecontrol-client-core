//! Der Notausgang: hebt die Internetsperre auf, auch wenn der Dienst nicht läuft oder nicht mehr will. Nur mit Administratorrechten.
//! Ausgesetzt bleibt sie, bis das Verbinden wieder einmal gelingt.

use super::{block, failed, folder, wide, Failed, SERVICE};
use crate::store::{Memory, Store};
use std::time::{Duration, Instant};
use windows::core::PCWSTR;
use windows::Win32::System::Services::*;

const ENDS: Duration = Duration::from_secs(30);

struct Handle(SC_HANDLE);
impl Drop for Handle {
    fn drop(&mut self) {
        let _ = unsafe { CloseServiceHandle(self.0) };
    }
}

fn service() -> Result<Handle, Failed> {
    let name = wide(SERVICE);
    unsafe {
        let m = Handle(OpenSCManagerW(None, None, SC_MANAGER_CONNECT).map_err(failed("manager"))?);
        OpenServiceW(m.0, PCWSTR(name.as_ptr()), SERVICE_STOP | SERVICE_START | SERVICE_QUERY_STATUS).map(Handle).map_err(failed("service"))
    }
}

fn stop(s: &Handle) -> Result<(), Failed> {
    let mut now = SERVICE_STATUS::default();
    let _ = unsafe { ControlService(s.0, SERVICE_CONTROL_STOP, &mut now) };
    let until = Instant::now() + ENDS;
    loop {
        unsafe { QueryServiceStatus(s.0, &mut now) }.map_err(failed("service"))?;
        if now.dwCurrentState == SERVICE_STOPPED {
            return Ok(());
        }
        if Instant::now() > until {
            return Err(Failed("service_stop", 0));
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// Die Sperre ist danach weg, sonst sagt Err, woran es lag. Dass der Dienst sich nicht anhalten oder wieder starten lässt, hält es
/// nicht auf: Dann steht das im Ergebnis. → ob er wieder läuft
pub fn run() -> Result<bool, Failed> {
    let s = service();
    let stopped = s.as_ref().map_err(|f| *f).and_then(stop);
    // zuerst merken: Sonst stellte ein Dienst, der gleich startet, sie wieder her
    if let Ok(dir) = folder::place() {
        let store = Store::new(&dir);
        let _ = store.remember(&Memory { suspended: true, ..store.memory() });
    }
    block::off()?;
    let runs = match (&s, stopped) {
        (Ok(s), Ok(())) => unsafe { StartServiceW(s.0, None) }.is_ok(),
        _ => false,
    };
    if block::is_on()? {
        return Err(Failed("still_on", 0));
    }
    Ok(runs)
}
