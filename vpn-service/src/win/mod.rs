//! Windows: die Pipe, wer am anderen Ende ist, das Ereignisprotokoll.

pub mod block;
pub mod caller;
pub mod folder;
pub mod http;
pub mod log;
pub mod pipe;
pub mod rescue;
pub mod setup;
pub mod tunnel;

use windows::core::PCWSTR;
use windows::Win32::Foundation::{CloseHandle, HANDLE};
use windows::Win32::System::Threading::CreateEventW;

pub const SERVICE: &str = "GateControlVpn";
/// Unter diesem Anfang dürfen nur Administratoren eine Pipe anlegen, auch solange der Dienst nicht läuft.
pub const PIPE: &str = r"\\.\pipe\ProtectedPrefix\Administrators\GateControl.Vpn";

/// Ein Schritt, der nicht ging, mit dem Fehlercode von Windows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Failed(pub &'static str, pub u32);

pub fn failed(step: &'static str) -> impl Fn(windows::core::Error) -> Failed {
    move |e| {
        let h = e.code().0 as u32;
        Failed(step, if h & 0xffff_0000 == 0x8007_0000 { h & 0xffff } else { h })
    }
}

pub fn wide(s: impl AsRef<std::ffi::OsStr>) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    s.as_ref().encode_wide().chain(std::iter::once(0)).collect()
}

pub struct Owned(pub HANDLE);
// SAFETY: Diese Handles (Ereignisse, Pipes, Token) gelten im ganzen Prozess.
unsafe impl Send for Owned {}
unsafe impl Sync for Owned {}

impl Owned {
    /// Ein Ereignis, das gesetzt bleibt, bis es jemand zurücksetzt
    pub fn event() -> Result<Owned, Failed> {
        unsafe { CreateEventW(None, true, false, PCWSTR::null()) }.map(Owned).map_err(failed("event"))
    }
}

impl Drop for Owned {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            let _ = unsafe { CloseHandle(self.0) };
        }
    }
}
