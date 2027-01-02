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

fn service(name: &str, rights: u32) -> Result<Handle, Failed> {
    let name = wide(name);
    unsafe {
        let m = Handle(OpenSCManagerW(None, None, SC_MANAGER_CONNECT).map_err(failed("manager"))?);
        OpenServiceW(m.0, PCWSTR(name.as_ptr()), rights).map(Handle).map_err(failed("service"))
    }
}

/// Anhalten und warten, bis er wirklich weg ist
pub fn stop(s: SC_HANDLE) -> Result<(), Failed> {
    let mut now = SERVICE_STATUS::default();
    let _ = unsafe { ControlService(s, SERVICE_CONTROL_STOP, &mut now) };
    let until = Instant::now() + ENDS;
    loop {
        unsafe { QueryServiceStatus(s, &mut now) }.map_err(failed("service"))?;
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
    // ohne den Filterdienst von Windows ist keine Sperre aufzuheben; meist darf ihn nur Windows selbst starten
    if let Ok(filters) = service("BFE", SERVICE_START) {
        let _ = unsafe { StartServiceW(filters.0, None) };
    }
    let s = service(SERVICE, SERVICE_STOP | SERVICE_START | SERVICE_QUERY_STATUS | SERVICE_CHANGE_CONFIG);
    let stopped = s.as_ref().map_err(|f| *f).and_then(|s| stop(s.0));
    // Zuerst merken: Sonst stellte der Dienst sie wieder her, gleich oder nach dem nächsten Hochfahren
    let kept = folder::place().ok().map(|dir| Store::new(&dir)).is_some_and(|s| s.remember(&Memory { suspended: true, ..s.memory() }).is_ok());
    if let (false, Ok(s)) = (kept, &s) {
        // dann soll er gar nicht mehr von selbst starten; Windows setzt die Filter dann auch nicht wieder ein
        let same = ENUM_SERVICE_TYPE(SERVICE_NO_CHANGE);
        let _ = unsafe { ChangeServiceConfigW(s.0, same, SERVICE_DEMAND_START, SERVICE_ERROR(SERVICE_NO_CHANGE), None, None, None, None, None, None, None) };
    }
    block::off()?;
    let runs = match (&s, stopped) {
        (Ok(s), Ok(())) if kept => unsafe { StartServiceW(s.0, None) }.is_ok(),
        _ => false,
    };
    if block::is_on()? {
        return Err(Failed("still_on", 0));
    }
    Ok(runs)
}
