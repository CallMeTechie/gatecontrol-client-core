//! Was vom Betriebssystem abhängt: Kennung einer offenen Datei, freier Platz, „Downloads“, Kennzeichnung, Zeigen im Ordner.
//! Linux gibt es nur für die Tests.

use std::fs::File;
use std::io;
use std::path::{Path, PathBuf};

/// Dieselbe Datei? Laufwerk und Nummer.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct FileId(pub u64, pub u128);

#[cfg(windows)]
mod imp {
    use super::*;
    use std::ffi::OsString;
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
    use std::os::windows::io::AsRawHandle;
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::Storage::FileSystem::*;
    use windows::Win32::System::Com::{CoInitializeEx, CoTaskMemFree, COINIT_APARTMENTTHREADED};
    use windows::Win32::UI::Shell::*;

    pub fn wide(p: &Path) -> Vec<u16> {
        p.as_os_str().encode_wide().chain(std::iter::once(0)).collect()
    }

    pub fn id(f: &File) -> io::Result<FileId> {
        let mut i = FILE_ID_INFO::default();
        let h = HANDLE(f.as_raw_handle());
        let full = unsafe { GetFileInformationByHandleEx(h, FileIdInfo, &mut i as *mut _ as _, std::mem::size_of::<FILE_ID_INFO>() as u32) };
        if full.is_ok() {
            return Ok(FileId(i.VolumeSerialNumber, u128::from_le_bytes(i.FileId.Identifier)));
        }
        // FAT und manche Netzlaufwerke kennen nur die kurze Nummer
        let mut b = BY_HANDLE_FILE_INFORMATION::default();
        unsafe { GetFileInformationByHandle(h, &mut b) }?;
        Ok(FileId(b.dwVolumeSerialNumber as u64, ((b.nFileIndexHigh as u128) << 32) | b.nFileIndexLow as u128))
    }

    /// Wohin der offene Handle wirklich führt, als Text zum Anzeigen.
    pub fn final_path(f: &File) -> Option<String> {
        let mut buf = vec![0u16; 32768];
        let n = unsafe { GetFinalPathNameByHandleW(HANDLE(f.as_raw_handle()), &mut buf, FILE_NAME_NORMALIZED) } as usize;
        if n == 0 || n >= buf.len() {
            return None;
        }
        let s = OsString::from_wide(&buf[..n]).to_string_lossy().to_string();
        Some(match s.strip_prefix(r"\\?\UNC\") {
            Some(r) => format!(r"\\{r}"),
            None => s.strip_prefix(r"\\?\").unwrap_or(&s).to_string(),
        })
    }

    /// Verknüpfung, Junction oder eingehängtes Laufwerk? Nicht: Platzhalter von OneDrive und GateControl Drive.
    pub fn is_link(p: &Path, m: &std::fs::Metadata) -> bool {
        const REPARSE: u32 = 0x400;
        if m.file_attributes() & REPARSE == 0 {
            return false;
        }
        let w = wide(p);
        let mut d = WIN32_FIND_DATAW::default();
        match unsafe { FindFirstFileW(PCWSTR(w.as_ptr()), &mut d) } {
            Ok(h) => {
                let _ = unsafe { FindClose(h) };
                // Bit „name surrogate“: steht für einen anderen Ort (IsReparseTagNameSurrogate)
                d.dwReserved0 & 0x2000_0000 != 0
            }
            Err(_) => true,
        }
    }

    /// Öffnen zum Lesen, ohne andere am Schreiben oder Löschen zu hindern; `link`: die Verknüpfung selbst.
    pub fn open(p: &Path, link: bool) -> io::Result<File> {
        let mut flags = FILE_FLAG_BACKUP_SEMANTICS.0;
        if link {
            flags |= FILE_FLAG_OPEN_REPARSE_POINT.0;
        }
        std::fs::OpenOptions::new().read(true).custom_flags(flags).open(p)
    }

    /// Zeiten nur für Tests; unter Windows gibt es sie nicht
    pub fn test_ms(_name: &str) -> Option<std::time::Duration> {
        None
    }
    pub fn room(dir: &Path) -> Option<u64> {
        let w = wide(dir);
        let mut free = 0u64;
        unsafe { GetDiskFreeSpaceExW(PCWSTR(w.as_ptr()), Some(&mut free), None, None) }.ok()?;
        Some(free)
    }

    pub fn downloads() -> Option<PathBuf> {
        unsafe {
            let p = SHGetKnownFolderPath(&FOLDERID_Downloads, KF_FLAG_CREATE, None).ok()?;
            let out = PathBuf::from(OsString::from_wide(p.as_wide()));
            CoTaskMemFree(Some(p.0 as _));
            Some(out)
        }
    }

    /// Wie ein Browser: Zone 3, Internet. Weder Adresse noch Name des Servers.
    pub fn mark(p: &Path) -> bool {
        let mut s = p.as_os_str().to_os_string();
        s.push(":Zone.Identifier");
        std::fs::write(s, "[ZoneTransfer]\r\nZoneId=3\r\n").is_ok()
    }

    /// Umbenennen, das nie überschreibt.
    pub fn rename_new(from: &Path, to: &Path) -> io::Result<()> {
        let (a, b) = (wide(from), wide(to));
        unsafe { MoveFileExW(PCWSTR(a.as_ptr()), PCWSTR(b.as_ptr()), MOVE_FILE_FLAGS(0)) }?;
        Ok(())
    }

    /// Löschen, wenn `same` es für die geöffnete Datei sagt → gelöscht? Gelöscht wird genau diese, nicht was gerade so heißt.
    /// Solange sie offen ist, schreibt niemand hinein; hat sie jemand zum Schreiben offen, geht das Öffnen nicht.
    pub fn remove_if(p: &Path, same: impl Fn(&File) -> bool) -> io::Result<bool> {
        let f = std::fs::OpenOptions::new()
            .access_mode(DELETE.0 | FILE_READ_ATTRIBUTES.0)
            .share_mode(FILE_SHARE_READ.0)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS.0 | FILE_FLAG_OPEN_REPARSE_POINT.0)
            .open(p)?;
        if !same(&f) {
            return Ok(false);
        }
        let d = FILE_DISPOSITION_INFO { DeleteFile: true };
        unsafe { SetFileInformationByHandle(HANDLE(f.as_raw_handle()), FileDispositionInfo, &d as *const _ as _, std::mem::size_of_val(&d) as u32) }?;
        Ok(true)
    }

    /// Den Ordner mit der ausgewählten Datei zeigen. Nichts wird geöffnet oder gestartet.
    pub fn show(p: &Path) -> bool {
        let w = wide(p);
        unsafe {
            let _ = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
            let pidl = ILCreateFromPathW(PCWSTR(w.as_ptr()));
            if pidl.is_null() {
                return false;
            }
            let ok = SHOpenFolderAndSelectItems(pidl, None, 0).is_ok();
            ILFree(Some(pidl));
            ok
        }
    }

    pub const PATH_MAX: usize = 259; // mehr kann der Explorer weder öffnen noch löschen

    pub fn path_len(p: &Path) -> usize {
        p.as_os_str().encode_wide().count()
    }
}

#[cfg(not(windows))]
mod imp {
    use super::*;
    use std::os::unix::fs::MetadataExt;

    pub fn id(f: &File) -> io::Result<FileId> {
        let m = f.metadata()?;
        Ok(FileId(m.dev(), m.ino() as u128))
    }
    pub fn final_path(f: &File) -> Option<String> {
        use std::os::fd::AsRawFd;
        std::fs::read_link(format!("/proc/self/fd/{}", f.as_raw_fd())).ok().map(|p| p.to_string_lossy().to_string())
    }
    pub fn is_link(_p: &Path, m: &std::fs::Metadata) -> bool {
        m.file_type().is_symlink()
    }
    pub fn open(p: &Path, link: bool) -> io::Result<File> {
        if link && std::fs::symlink_metadata(p)?.file_type().is_symlink() {
            return Err(io::Error::other("link"));
        }
        File::open(p)
    }
    pub fn test_ms(name: &str) -> Option<std::time::Duration> {
        std::env::var(name).ok()?.parse().ok().map(std::time::Duration::from_millis)
    }
    pub fn room(_dir: &Path) -> Option<u64> {
        Some(1 << 40)
    }
    pub fn downloads() -> Option<PathBuf> {
        std::env::var_os("GC_TEST_DOWNLOADS").map(PathBuf::from)
    }
    pub fn mark(_p: &Path) -> bool {
        false
    }
    pub fn rename_new(from: &Path, to: &Path) -> io::Result<()> {
        std::fs::hard_link(from, to)?;
        std::fs::remove_file(from)
    }
    pub fn remove_if(p: &Path, same: impl Fn(&File) -> bool) -> io::Result<bool> {
        if !same(&open(p, true)?) {
            return Ok(false);
        }
        std::fs::remove_file(p).map(|()| true)
    }
    pub fn show(_p: &Path) -> bool {
        true
    }
    pub const PATH_MAX: usize = 4000;
    pub fn path_len(p: &Path) -> usize {
        p.as_os_str().len()
    }
}

pub use imp::*;
