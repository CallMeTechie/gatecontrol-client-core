//! Windows: Tunnel, Kill-Switch, Pipe und der Dienst selbst.

pub mod block;
pub mod control;
pub mod folder;
pub mod pipe;
pub mod tunnel;

use std::path::{Path, PathBuf};

pub const SERVICE: &str = "GcVpnVersuch";
/// Unter diesem Anfang dürfen nur Administratoren eine Pipe anlegen.
pub const PIPE: &str = r"\\.\pipe\ProtectedPrefix\Administrators\GateControl VPN Versuch";

/// Ein Schritt, der nicht ging, mit dem Fehlercode von Windows.
#[derive(Clone, Debug)]
pub struct Failed(pub &'static str, pub u32);

pub fn check(step: &'static str, code: u32) -> Result<(), Failed> {
    if code == 0 {
        Ok(())
    } else {
        Err(Failed(step, code))
    }
}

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

/// Welche Rechte das Token dieses Prozesses hat (für das Ergebnis des Versuchs: Was abgewählt ist, fehlt hier).
pub fn privileges() -> Vec<String> {
    use windows::core::PWSTR;
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::Security::*;
    use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    let mut token = HANDLE::default();
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) }.is_err() {
        return vec!["?".into()];
    }
    let token = pipe::Event(token);
    let mut buf = [0u64; 256];
    let mut n = 0;
    if unsafe { GetTokenInformation(token.0, TokenPrivileges, Some(buf.as_mut_ptr().cast()), std::mem::size_of_val(&buf) as u32, &mut n) }.is_err() {
        return vec!["?".into()];
    }
    let base = buf.as_ptr().cast::<TOKEN_PRIVILEGES>();
    // SAFETY: Windows hat so viele Einträge in den Puffer geschrieben, wie es nennt
    let list = unsafe { std::slice::from_raw_parts(std::ptr::addr_of!((*base).Privileges).cast::<LUID_AND_ATTRIBUTES>(), (*base).PrivilegeCount as usize) };
    list.iter()
        .map(|p| {
            let mut name = [0u16; 64];
            let mut len = name.len() as u32;
            match unsafe { LookupPrivilegeNameW(None, &p.Luid, Some(PWSTR(name.as_mut_ptr())), &mut len) } {
                Ok(()) => String::from_utf16_lossy(&name[..len as usize]),
                Err(_) => "?".into(),
            }
        })
        .collect()
}

/// Der Ordner der exe („Programme“, nur Administratoren ändern ihn); darin `data` mit dem Bestand des Dienstes.
pub fn home() -> PathBuf {
    std::env::current_exe().ok().and_then(|p| p.parent().map(Path::to_path_buf)).unwrap_or_default()
}

pub fn data() -> PathBuf {
    home().join("data")
}
