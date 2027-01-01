//! Das Ereignisprotokoll von Windows („Anwendung“). Nur feste Sätze und Fehlercodes: keine Konten, Adressen oder Pfade.

use super::{wide, Failed, SERVICE};
use windows::core::PCWSTR;
use windows::Win32::System::EventLog::*;

pub fn warn(what: &str, f: Failed) {
    write(EVENTLOG_WARNING_TYPE, 1, &format!("{what} ({} {})", f.0, f.1));
}

pub fn info(what: &str) {
    write(EVENTLOG_INFORMATION_TYPE, 2, what);
}

fn write(kind: REPORT_EVENT_TYPE, id: u32, text: &str) {
    let (source, text) = (wide(SERVICE), wide(text));
    unsafe {
        let Ok(h) = RegisterEventSourceW(PCWSTR::null(), PCWSTR(source.as_ptr())) else { return };
        let _ = ReportEventW(h, kind, 0, id, None, 0, Some(&[PCWSTR(text.as_ptr())]), None);
        let _ = DeregisterEventSource(h);
    }
}
