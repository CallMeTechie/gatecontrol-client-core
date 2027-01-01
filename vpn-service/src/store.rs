//! Was der Dienst sich merkt: eine Datei in seinem geschützten Ordner (`win/folder.rs`).

use serde::{Deserialize, Serialize};
use std::fmt;
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};

const FILE: &str = "state.json";
const NEXT: &str = "state.new";
const LARGEST: u64 = 256 * 1024;

/// Ein Zugangsschlüssel, der nie in einer Ausgabe steht
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Secret(pub String);

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret")
    }
}

/// Ein Schlüssel, der gerade ausprobiert wird. Steht schon vorher hier: Mit der ersten Benutzung gilt am Server der alte nicht mehr.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Candidate {
    pub server: String,
    pub key: Secret,
    /// Ein Administrator richtet ein: Es darf auch ein anderes Gerät oder ein anderer Server sein
    pub set_up: bool,
}

/// Was der Server vorschreibt
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Policy {
    pub always_on: bool,
    pub kill_switch: bool,
}

/// Felder, die diese Fassung nicht kennt, bleiben beim Speichern erhalten: Nach einem gescheiterten Update läuft wieder die vorige.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Kept {
    /// Wo der Dienst fragt: `https://name` oder mit Port
    #[serde(skip_serializing_if = "Option::is_none")]
    pub server: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key: Option<Secret>,
    /// Die Konfiguration, wie sie der Server gab, und nur, wenn sie gültig war (`conf.rs`)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub config: Option<Secret>,
    /// Die Prüfsumme des Servers zu `config`
    #[serde(skip_serializing_if = "Option::is_none")]
    pub config_hash: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub policy: Option<Policy>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub policy_etag: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub candidate: Option<Candidate>,
    #[serde(flatten)]
    pub unknown: serde_json::Map<String, serde_json::Value>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Broken {
    /// Die Datei ist da, aber nicht zu lesen: Sie bleibt, wie sie ist
    Unreadable,
    Content,
}

pub struct Store {
    dir: PathBuf,
}

impl Store {
    pub fn new(dir: &Path) -> Store {
        Store { dir: dir.to_path_buf() }
    }

    /// Keine Datei heißt: noch nichts eingerichtet. Eine beschädigte ist etwas anderes.
    pub fn load(&self) -> Result<Kept, Broken> {
        let f = match std::fs::File::open(self.dir.join(FILE)) {
            Ok(f) => f,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Kept::default()),
            Err(_) => return Err(Broken::Unreadable),
        };
        let mut b = Vec::new();
        f.take(LARGEST + 1).read_to_end(&mut b).map_err(|_| Broken::Unreadable)?;
        if b.len() as u64 > LARGEST {
            return Err(Broken::Content);
        }
        serde_json::from_slice(&b).map_err(|_| Broken::Content)
    }

    /// Erst vollständig daneben, dann an die Stelle der alten: Zu jeder Zeit ist eine ganze Datei da.
    pub fn save(&self, k: &Kept) -> std::io::Result<()> {
        let next = self.dir.join(NEXT);
        let mut f = std::fs::File::create(&next)?;
        f.write_all(&serde_json::to_vec(k)?)?;
        f.sync_all()?;
        drop(f);
        std::fs::rename(next, self.dir.join(FILE))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Dir(PathBuf);
    impl Dir {
        fn new(name: &str) -> Dir {
            let d = std::env::temp_dir().join(format!("gc-vpn-store-{}-{name}", std::process::id()));
            std::fs::create_dir(&d).unwrap();
            Dir(d)
        }
    }
    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn kept() -> Kept {
        Kept { server: Some("https://gc.example.com".into()), key: Some(Secret("geheim-1".into())), ..Kept::default() }
    }

    #[test]
    fn keeps_and_replaces() {
        let d = Dir::new("keeps");
        let s = Store::new(&d.0);
        assert_eq!(s.load(), Ok(Kept::default()));
        s.save(&kept()).unwrap();
        // ein Rest von einem Abbruch beim Schreiben stört nicht, und er zählt nie
        std::fs::write(d.0.join(NEXT), b"{\"server\":\"htt").unwrap();
        assert_eq!(s.load(), Ok(kept()));
        let other = Kept { config: Some(Secret("[Interface]".into())), ..kept() };
        s.save(&other).unwrap();
        assert_eq!(s.load(), Ok(other));
        assert!(!d.0.join(NEXT).exists());
    }

    #[test]
    fn what_a_newer_one_has_written_stays() {
        let d = Dir::new("newer");
        let s = Store::new(&d.0);
        std::fs::write(d.0.join(FILE), br#"{"server":"https://gc.example.com","later":{"a":[1]}}"#).unwrap();
        let mut k = s.load().unwrap();
        k.key = Some(Secret("geheim-2".into()));
        s.save(&k).unwrap();
        let v: serde_json::Value = serde_json::from_slice(&std::fs::read(d.0.join(FILE)).unwrap()).unwrap();
        assert_eq!(v, serde_json::json!({ "server": "https://gc.example.com", "key": "geheim-2", "later": { "a": [1] } }));
    }

    #[test]
    fn a_broken_one_is_not_an_empty_one() {
        let d = Dir::new("broken");
        let s = Store::new(&d.0);
        let large = format!("{{\"x\":\"{}\"}}", "x".repeat(LARGEST as usize));
        for b in ["", "{", "[]", "{\"server\":1}", "{\"server\":\"a\",\"server\":\"b\"}", &large] {
            std::fs::write(d.0.join(FILE), b).unwrap();
            assert_eq!(s.load(), Err(Broken::Content), "{}", &b[..b.len().min(40)]);
            assert_eq!(std::fs::read(d.0.join(FILE)).unwrap(), b.as_bytes());
        }
        std::fs::remove_file(d.0.join(FILE)).unwrap();
        std::fs::create_dir(d.0.join(FILE)).unwrap();
        assert_eq!(s.load(), Err(Broken::Unreadable));
        assert!(s.save(&kept()).is_err());
    }

    #[test]
    fn a_secret_is_never_printed() {
        assert!(!format!("{:?}", kept()).contains("geheim"));
    }
}
