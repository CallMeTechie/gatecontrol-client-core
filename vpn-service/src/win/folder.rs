//! Der geschützte Ordner: entsteht in einem Schritt mit seinen Rechten. Einen, den jemand anders angelegt hat, übernimmt der
//! Dienst nie; er kommt beiseite.

use super::{failed, wide, Failed};
use std::os::windows::fs::MetadataExt;
use std::path::{Path, PathBuf};
use windows::core::{BOOL, PCWSTR, PWSTR};
use windows::Win32::Foundation::{LocalFree, ERROR_ALREADY_EXISTS, ERROR_SUCCESS, HLOCAL};
use windows::Win32::Security::Authorization::*;
use windows::Win32::Security::*;
use windows::Win32::Storage::FileSystem::{CreateDirectoryW, FILE_ATTRIBUTE_REPARSE_POINT};
use windows::Win32::System::Com::CoTaskMemFree;
use windows::Win32::UI::Shell::{FOLDERID_ProgramData, SHGetKnownFolderPath, KF_FLAG_DONT_VERIFY};

/// Direkt unter ProgramData: `GateControl` dort kann jedes Konto vorher angelegt haben.
const NAME: &str = "GateControlVpnService";
// Besitzer Administratoren; nur System und Administratoren, nichts geerbt
const RIGHTS: &str = "O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";
const TRIES: u32 = 5;

/// Der Ort kommt von Windows, nicht aus einer Umgebungsvariablen.
pub fn place() -> Result<PathBuf, Failed> {
    unsafe {
        let p = SHGetKnownFolderPath(&FOLDERID_ProgramData, KF_FLAG_DONT_VERIFY, None).map_err(failed("folder_place"))?;
        let s = p.to_string();
        CoTaskMemFree(Some(p.0.cast()));
        Ok(PathBuf::from(s.map_err(|_| Failed("folder_place", 13))?).join(NAME))
    }
}

/// Ok(false): Dort ist schon etwas.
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

/// Besitzer und Rechte als Text; None: kein gewöhnlicher Ordner, oder nicht zu lesen.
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

/// Genau der Besitzer und genau die Rechte, mit denen er angelegt wurde
pub fn is_ours(dir: &Path) -> bool {
    rights(dir).as_deref() == Some("O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)")
}

/// → wie oft etwas Fremdes beiseitekam. Danach gehört der Ordner dem Dienst.
pub fn prepare(dir: &Path) -> Result<u32, Failed> {
    for n in 0..TRIES {
        if create(dir)? || is_ours(dir) {
            return Ok(n);
        }
        // ein Name, den es noch nicht gibt: Umbenennen ersetzt nichts
        let aside =
            (0..1000).map(|i| dir.with_extension(format!("fremd-{i}"))).find(|p| std::fs::symlink_metadata(p).is_err()).ok_or(Failed("folder_aside", 183))?;
        std::fs::rename(dir, aside).map_err(|e| Failed("folder_aside", e.raw_os_error().unwrap_or(1) as u32))?;
    }
    Err(Failed("folder_taken", 183))
}
