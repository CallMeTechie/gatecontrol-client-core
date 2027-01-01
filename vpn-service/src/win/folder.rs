//! Der geschützte Ordner: entsteht in einem Schritt mit seinen Rechten. Einen, den jemand anders angelegt hat, übernimmt der
//! Dienst nie; er kommt beiseite.

use super::{failed, wide, Failed};
use std::os::windows::fs::MetadataExt;
use std::path::Path;
use windows::core::{BOOL, PCWSTR, PWSTR};
use windows::Win32::Foundation::{LocalFree, ERROR_ALREADY_EXISTS, ERROR_SUCCESS, HLOCAL};
use windows::Win32::Security::Authorization::*;
use windows::Win32::Security::*;
use windows::Win32::Storage::FileSystem::{CreateDirectoryW, FILE_ATTRIBUTE_REPARSE_POINT};

// Besitzer Administratoren; nur System und Administratoren, nichts geerbt
const RIGHTS: &str = "O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";

fn create(dir: &Path) -> Result<bool, Failed> {
    let (name, rights) = (wide(dir), wide(RIGHTS));
    let mut sd = PSECURITY_DESCRIPTOR::default();
    unsafe { ConvertStringSecurityDescriptorToSecurityDescriptorW(PCWSTR(rights.as_ptr()), SDDL_REVISION_1, &mut sd, None) }
        .map_err(failed("folder_rights"))?;
    let sa = SECURITY_ATTRIBUTES { nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32, lpSecurityDescriptor: sd.0, bInheritHandle: BOOL(0) };
    let r = unsafe { CreateDirectoryW(PCWSTR(name.as_ptr()), Some(&sa)) };
    unsafe { LocalFree(Some(HLOCAL(sd.0))) };
    match r {
        Ok(()) => Ok(true),
        Err(e) if e.code() == ERROR_ALREADY_EXISTS.to_hresult() => Ok(false),
        Err(e) => Err(failed("folder")(e)),
    }
}

/// Besitzer und Rechte als Text; None: kein gewöhnlicher Ordner.
fn rights(dir: &Path) -> Option<String> {
    let m = std::fs::symlink_metadata(dir).ok()?;
    if !m.is_dir() || m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0 {
        return None;
    }
    let name = wide(dir);
    let what = OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;
    let mut sd = PSECURITY_DESCRIPTOR::default();
    if unsafe { GetNamedSecurityInfoW(PCWSTR(name.as_ptr()), SE_FILE_OBJECT, what, None, None, None, None, &mut sd) } != ERROR_SUCCESS {
        return None;
    }
    let mut text = PWSTR::null();
    let r = unsafe { ConvertSecurityDescriptorToStringSecurityDescriptorW(sd, SDDL_REVISION_1, what, &mut text, None) };
    let s = r.ok().and_then(|()| unsafe { text.to_string() }.ok());
    unsafe {
        LocalFree(Some(HLOCAL(text.0.cast())));
        LocalFree(Some(HLOCAL(sd.0)));
    }
    s
}

pub fn is_ours(dir: &Path) -> bool {
    rights(dir).as_deref() == Some("O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)")
}

/// → wie oft etwas Fremdes beiseite kam.
pub fn prepare(dir: &Path) -> Result<u32, Failed> {
    for n in 0..5 {
        if create(dir)? || is_ours(dir) {
            return Ok(n);
        }
        let aside = dir.with_extension(format!("fremd-{}-{n}", std::process::id()));
        std::fs::rename(dir, aside).map_err(|e| Failed("folder_aside", e.raw_os_error().unwrap_or(1) as u32))?;
    }
    Err(Failed("folder_taken", 183))
}
