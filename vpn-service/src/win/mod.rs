//! Windows: Tunnel, Kill-Switch, Pipe und der Dienst selbst.

pub mod block;
pub mod control;
pub mod pipe;
pub mod tunnel;

use std::path::{Path, PathBuf};

pub const SERVICE: &str = "GcVpnVersuch";
pub const PIPE: &str = r"\\.\pipe\GateControl VPN Versuch";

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

/// Der Ordner der exe („Programme“, nur Administratoren ändern ihn); darin `data` mit dem Bestand des Dienstes.
pub fn home() -> PathBuf {
    std::env::current_exe().ok().and_then(|p| p.parent().map(Path::to_path_buf)).unwrap_or_default()
}

pub fn data() -> PathBuf {
    home().join("data")
}
