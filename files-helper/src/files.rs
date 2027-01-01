//! Gewählte Dateien und Downloads. Alles hier darf nur, was die angemeldete Person darf.

use crate::sys::{self, FileId};
use std::collections::HashMap;
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};

pub const ITEMS_MAX: usize = 20_000;
const DEPTH_MAX: usize = 60; // der Server nimmt 64
const LISTED_MAX: usize = 50;
const OPEN_MAX: usize = 8;
const PART_OLD: Duration = Duration::from_secs(24 * 60 * 60);
const KEEP_FREE: u64 = 512 * 1024 * 1024;
const BEAT: Duration = Duration::from_secs(5);

pub type Res<T> = Result<T, &'static str>;

fn code(e: &io::Error) -> &'static str {
    match e.kind() {
        io::ErrorKind::StorageFull | io::ErrorKind::QuotaExceeded => "local_space",
        _ => "local_denied",
    }
}

struct Chosen {
    path: PathBuf,
    id: FileId,
    size: u64,
    changed: Option<SystemTime>,
}

pub struct Item {
    /// None: ein leerer Ordner
    pub file: Option<(u32, String, u64)>,
    pub folders: Vec<String>,
    /// Die Person hat eine Verknüpfung gewählt: wohin sie führt
    pub link: Option<String>,
}

#[derive(Default)]
pub struct Skipped {
    pub links: Vec<String>,
    pub denied: Vec<String>,
    pub other: Vec<String>,
    pub more: usize,
}

impl Skipped {
    fn add(&mut self, kind: &str, folders: &[String], name: &str) {
        if self.links.len() + self.denied.len() + self.other.len() >= LISTED_MAX {
            self.more += 1;
            return;
        }
        let mut p = folders.to_vec();
        p.push(name.to_string());
        let s = p.join("/");
        match kind {
            "links" => self.links.push(s),
            "denied" => self.denied.push(s),
            _ => self.other.push(s),
        }
    }
}

struct Out {
    dir: PathBuf,
    tmp: PathBuf,
    file: Option<File>,
    marked: bool,
    /// Kennung und Größe, wie sie der eigene Handle beim Schließen sah
    own: Option<(FileId, u64)>,
}

/// Fertig gespeichert. `was`: genau diese Datei in genau diesem Zustand; None: das ließ sich nicht feststellen.
struct Saved {
    path: PathBuf,
    was: Option<Chosen>,
}

#[derive(Default)]
pub struct Files {
    chosen: HashMap<u32, Chosen>,
    open: HashMap<u32, File>,
    outs: HashMap<u32, Out>,
    saved: HashMap<u32, Saved>,
    next: u32,
    /// Auftrag, der gerade Ordner durchgeht, und das letzte Lebenszeichen dazu
    beat: Option<(u64, Instant)>,
}

fn text(s: &std::ffi::OsStr) -> String {
    s.to_string_lossy().to_string()
}

impl Files {
    fn number(&mut self) -> u32 {
        self.next += 1;
        self.next
    }

    // ─── gewählte Dateien ───

    /// Was die Person gewählt hat, Ordner mit Inhalt. Darin wird keiner Verknüpfung gefolgt, sie wird genannt.
    pub fn choose(&mut self, r: u64, paths: &[String]) -> Res<(Vec<Item>, Skipped)> {
        self.beat = Some((r, Instant::now()));
        let before = self.next;
        let mut items = Vec::new();
        let mut skipped = Skipped::default();
        let mut seen = 0usize;
        let done = self.choose_all(paths, &mut items, &mut skipped, &mut seen);
        self.beat = None;
        if let Err(e) = done {
            self.chosen.retain(|n, _| *n <= before);
            return Err(e);
        }
        Ok((items, skipped))
    }

    /// Nach jedem Eintrag: Auf einem langsamen Netzlaufwerk soll der Client sehen, dass es weitergeht. Hängt ein einzelner
    /// Zugriff, kommt kein Zeichen, und seine Frist läuft ab.
    fn alive(&mut self) {
        if let Some(d) = sys::test_ms("GC_TEST_SLOW") {
            std::thread::sleep(d);
        }
        let Some((r, last)) = &mut self.beat else { return };
        if last.elapsed() >= sys::test_ms("GC_TEST_BEAT").unwrap_or(BEAT) {
            *last = Instant::now();
            let _ = crate::serve::say(&serde_json::json!({ "r": r, "alive": true }));
            // ist er weg, merkt es die Antwort
        }
    }

    fn choose_all(&mut self, paths: &[String], items: &mut Vec<Item>, skipped: &mut Skipped, seen: &mut usize) -> Res<()> {
        for p in paths {
            self.alive();
            let given = Path::new(p);
            if !given.is_absolute() {
                return Err("invalid");
            }
            *seen += 1;
            if *seen > ITEMS_MAX {
                return Err("too_many");
            }
            let name = match given.file_name() {
                Some(n) => text(n),
                None => p.chars().filter(char::is_ascii_alphanumeric).collect::<String>() + "_", // ein ganzes Laufwerk
            };
            let Ok(own) = std::fs::symlink_metadata(given) else {
                skipped.add("denied", &[], &name);
                continue;
            };
            // Die Wahl selbst darf eine Verknüpfung sein. Ihr Ziel nennt der offene Handle, nicht der Text der Verknüpfung.
            let linked = sys::is_link(given, &own);
            let Ok(f) = sys::open(given, false) else {
                skipped.add("denied", &[], &name);
                continue;
            };
            let Ok(m) = f.metadata() else {
                skipped.add("denied", &[], &name);
                continue;
            };
            let link = if linked { Some(sys::final_path(&f).unwrap_or_else(|| "?".into())) } else { None };
            if m.is_dir() {
                drop(f);
                let from = items.len();
                self.walk(given, vec![name.clone()], items, skipped, seen)?;
                if let (Some(l), Some(first)) = (link, items.get_mut(from)) {
                    first.link = Some(l);
                }
            } else if m.is_file() {
                match self.take(given, &f, name.clone(), vec![]) {
                    Ok(mut i) => {
                        i.link = link;
                        items.push(i);
                    }
                    Err(_) => skipped.add("denied", &[], &name),
                }
            } else {
                skipped.add("other", &[], &name);
            }
        }
        Ok(())
    }

    fn take(&mut self, path: &Path, f: &File, name: String, folders: Vec<String>) -> io::Result<Item> {
        let m = f.metadata()?;
        let c = Chosen { path: path.to_path_buf(), id: sys::id(f)?, size: m.len(), changed: m.modified().ok() };
        let n = self.number();
        self.chosen.insert(n, c);
        Ok(Item { file: Some((n, name, m.len())), folders, link: None })
    }

    fn walk(&mut self, dir: &Path, folders: Vec<String>, items: &mut Vec<Item>, skipped: &mut Skipped, seen: &mut usize) -> Res<()> {
        let (own, above) = folders.split_last().expect("mindestens der gewählte Ordner");
        let list = std::fs::read_dir(dir).and_then(|r| {
            let mut l = Vec::new();
            for e in r {
                self.alive();
                *seen += 1;
                if *seen > ITEMS_MAX {
                    return Ok(None);
                }
                l.push(e?.file_name());
            }
            l.sort();
            Ok(Some(l))
        });
        let list = match list {
            Ok(Some(l)) => l,
            Ok(None) => return Err("too_many"),
            Err(_) => {
                skipped.add("denied", above, own);
                return Ok(());
            }
        };
        if list.is_empty() {
            items.push(Item { file: None, folders, link: None });
            return Ok(());
        }
        for n in list {
            self.alive();
            let p = dir.join(&n);
            let name = text(&n);
            let Ok(m) = std::fs::symlink_metadata(&p) else {
                skipped.add("denied", &folders, &name);
                continue;
            };
            if sys::is_link(&p, &m) {
                skipped.add("links", &folders, &name);
            } else if m.is_dir() {
                if folders.len() >= DEPTH_MAX {
                    skipped.add("other", &folders, &name);
                    continue;
                }
                let mut below = folders.clone();
                below.push(name);
                self.walk(&p, below, items, skipped, seen)?;
            } else if m.is_file() {
                match sys::open(&p, true).and_then(|f| self.take(&p, &f, name.clone(), folders.clone())) {
                    Ok(i) => items.push(i),
                    Err(_) => skipped.add("denied", &folders, &name),
                }
            } else {
                skipped.add("other", &folders, &name);
            }
        }
        Ok(())
    }

    fn same(c: &Chosen, f: &File) -> bool {
        let Ok(m) = f.metadata() else { return false };
        m.is_file() && m.len() == c.size && m.modified().ok() == c.changed && sys::id(f).is_ok_and(|i| i == c.id)
    }

    /// Öffnen zum Lesen. Eine andere oder geänderte Datei als die gewählte wird nicht gelesen.
    pub fn open(&mut self, n: u32) -> Res<u64> {
        let c = self.chosen.get(&n).ok_or("invalid")?;
        if self.open.len() >= OPEN_MAX {
            return Err("busy");
        }
        let f = sys::open(&c.path, false).map_err(|e| if e.kind() == io::ErrorKind::NotFound { "local_changed" } else { "local_denied" })?;
        if !Self::same(c, &f) {
            return Err("local_changed");
        }
        self.open.insert(n, f);
        Ok(c.size)
    }

    pub fn read(&mut self, n: u32, at: u64, len: usize) -> Res<Vec<u8>> {
        let f = self.open.get_mut(&n).ok_or("invalid")?;
        let mut b = vec![0u8; len];
        f.seek(SeekFrom::Start(at)).map_err(|_| "local_denied")?;
        f.read_exact(&mut b).map_err(|e| if e.kind() == io::ErrorKind::UnexpectedEof { "local_changed" } else { "local_denied" })?;
        Ok(b)
    }

    /// Fertig gelesen: noch dieselbe Datei mit demselben Stand?
    pub fn close(&mut self, n: u32) -> bool {
        match (self.open.remove(&n), self.chosen.get(&n)) {
            (Some(f), Some(c)) => Self::same(c, &f),
            _ => false,
        }
    }

    pub fn forget(&mut self, n: u32) {
        self.open.remove(&n);
        self.chosen.remove(&n);
    }

    // ─── Downloads ───

    /// Eine neue Datei in „Downloads“ unter vorläufigem Namen → (Nummer, Platz, längster möglicher Name)
    pub fn begin(&mut self) -> Res<(u32, u64, usize)> {
        if self.outs.len() >= OPEN_MAX {
            return Err("busy");
        }
        let dir = sys::downloads().ok_or("local_denied")?;
        std::fs::create_dir_all(&dir).map_err(|e| code(&e))?;
        sweep(&dir, self.outs.values().map(|o| o.tmp.clone()).collect());
        let room = sys::room(&dir).unwrap_or(u64::MAX).saturating_sub(KEEP_FREE);
        for _ in 0..8 {
            let tmp = dir.join(part_name());
            match std::fs::OpenOptions::new().write(true).create_new(true).open(&tmp) {
                Ok(f) => {
                    // vor dem ersten Byte: sie liegt nie ohne Kennzeichnung da
                    let marked = sys::mark(&tmp);
                    let n = self.number();
                    let max = sys::PATH_MAX.saturating_sub(sys::path_len(&dir) + 1).clamp(20, 255);
                    self.outs.insert(n, Out { dir, tmp, file: Some(f), marked, own: None });
                    return Ok((n, room, max));
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(code(&e)),
            }
        }
        Err("local_denied")
    }

    pub fn write(&mut self, n: u32, b: &[u8]) -> Res<()> {
        let f = self.outs.get_mut(&n).and_then(|o| o.file.as_mut()).ok_or("invalid")?;
        f.write_all(b).map_err(|e| code(&e))
    }

    /// Den endgültigen Namen geben → Some(gekennzeichnet) | None: der Name ist vergeben. Überschrieben wird nie.
    pub fn finish(&mut self, n: u32, name: &str) -> Res<Option<bool>> {
        if !plain(name) {
            return Err("invalid");
        }
        let o = self.outs.get_mut(&n).ok_or("invalid")?;
        if let Some(f) = o.file.take() {
            let _ = f.sync_all();
            o.own = sys::id(&f).ok().zip(f.metadata().ok().map(|m| m.len()));
        }
        let to = o.dir.join(name);
        // ein Virenscanner kann die neue Datei einen Augenblick festhalten
        for i in 0..7 {
            if std::fs::symlink_metadata(&to).is_ok() {
                return Ok(None);
            }
            match sys::rename_new(&o.tmp, &to) {
                Ok(()) => {
                    let marked = o.marked;
                    let was = o.own.and_then(|own| Self::stamp(&to, own));
                    self.outs.remove(&n);
                    self.saved.insert(n, Saved { path: to, was });
                    return Ok(Some(marked));
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => return Ok(None),
                Err(e) if i == 6 => return Err(code(&e)),
                Err(_) => std::thread::sleep(Duration::from_millis(50 << i)),
            }
        }
        Err("local_denied")
    }

    /// Der Stand der eben fertigen Datei. Erst nach dem Schließen steht ihre Zeit fest; gemerkt wird nur die, die es wirklich ist.
    fn stamp(path: &Path, own: (FileId, u64)) -> Option<Chosen> {
        let f = sys::open(path, true).ok()?;
        let m = f.metadata().ok()?;
        let id = sys::id(&f).ok()?;
        let changed = Some(m.modified().ok()?);
        (m.is_file() && (id, m.len()) == own).then(|| Chosen { path: path.to_path_buf(), id, size: m.len(), changed })
    }

    /// Doch nicht. → bleibt sie liegen? Eine unfertige verschwindet. Eine, die eben noch fertig geworden ist, nur, wenn sie
    /// noch genau die ist: Die Person kann sie längst ersetzt oder bearbeitet haben. Im Zweifel bleibt sie.
    pub fn drop_out(&mut self, n: u32) -> bool {
        // der offene Handle geht mit dem Eintrag zu
        if let Some(tmp) = self.outs.remove(&n).map(|o| o.tmp) {
            for i in 0..6 {
                match std::fs::remove_file(&tmp) {
                    Err(e) if e.kind() != io::ErrorKind::NotFound => std::thread::sleep(Duration::from_millis(50 << i)),
                    _ => return false,
                }
            }
            return false; // beim nächsten Mal räumt sweep() auf
        }
        let Some(s) = self.saved.remove(&n) else { return false };
        let Some(was) = s.was else { return true };
        for i in 0..4 {
            match sys::remove_if(&s.path, |f| Self::same(&was, f)) {
                Ok(gone) => return !gone,
                Err(e) if e.kind() == io::ErrorKind::NotFound => return false,
                // ein Virenscanner hält sie vielleicht einen Augenblick
                Err(_) => std::thread::sleep(Duration::from_millis(50 << i)),
            }
        }
        true
    }

    pub fn show(&self, n: u32) -> Res<bool> {
        self.saved.get(&n).map(|s| sys::show(&s.path)).ok_or("invalid")
    }

    /// Der Client ist weg: nichts Angefangenes bleibt.
    pub fn end(&mut self) {
        for n in self.outs.keys().copied().collect::<Vec<_>>() {
            self.drop_out(n);
        }
    }
}

/// Ein einzelner Name, kein Pfad und kein Datenstrom. Bereinigt hat ihn schon der Client (core windowsName).
fn plain(n: &str) -> bool {
    !n.is_empty()
        && n != "."
        && n != ".."
        && n.encode_utf16().count() <= 255
        && !n.ends_with(['.', ' '])
        && !n.chars().any(|c| c.is_control() || "<>:\"/\\|?*".contains(c))
}

fn part_name() -> String {
    // eindeutig genügt: angelegt wird nur neu, nie überschrieben
    use std::hash::{BuildHasher, Hasher, RandomState};
    let r = || RandomState::new().build_hasher().finish();
    format!("gc-{:016x}{:08x}.gcpart", r(), r() as u32)
}

fn is_part(n: &str) -> bool {
    n.strip_prefix("gc-").and_then(|r| r.strip_suffix(".gcpart")).is_some_and(|h| h.len() == 24 && h.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// Was ein mittendrin beendeter Lauf liegen ließ: nur eigene vorläufige Namen, nur alte.
fn sweep(dir: &Path, live: Vec<PathBuf>) {
    let Ok(list) = std::fs::read_dir(dir) else { return };
    for e in list.flatten().filter(|e| is_part(&text(&e.file_name()))).take(100) {
        let p = e.path();
        let old = std::fs::symlink_metadata(&p)
            .ok()
            .filter(|m| m.is_file())
            .and_then(|m| m.modified().ok())
            .and_then(|t| t.elapsed().ok())
            .is_some_and(|a| a > PART_OLD);
        if old && !live.contains(&p) {
            let _ = std::fs::remove_file(&p);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        for n in ["a.txt", "a (2).txt", ".x", "ä b"] {
            assert!(plain(n), "{n}");
        }
        for n in ["", ".", "..", "a/b", "a\\b", "a:b", "x.txt:Zone.Identifier", "C:", "a.", "a ", "a\u{0}", "a\nb", "*"] {
            assert!(!plain(n), "{n:?}");
        }
        assert!(!plain(&"x".repeat(256)));
        assert!(is_part(&part_name()));
        assert!(!is_part("mein.gcpart"));
        assert_ne!(part_name(), part_name());
    }
}
