//! Was der Dienst sich merkt: eine Datei in seinem geschützten Ordner (`win/folder.rs`).

use crate::route::Beside;
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::fmt;
use std::io::{ErrorKind, Read, Write};
use std::net::IpAddr;
use std::path::{Path, PathBuf};

const FILE: &str = "state.json";
const MEMORY: &str = "tunnel.json";
const LEAD: &str = "lead.json";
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
    /// Verbindet von selbst, wenn der Dienst beginnt; trennen darf man
    pub boot: bool,
    pub kill_switch: bool,
    /// Alles muss durch den Tunnel
    pub no_targets: bool,
}

/// Felder, die diese Fassung nicht kennt, bleiben beim Speichern erhalten: Nach einem gescheiterten Update läuft wieder die vorige.
#[derive(Clone, Default, PartialEq, Serialize, Deserialize)]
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
    /// Der neueste zuletzt
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub candidates: Vec<Candidate>,
    /// Der Ordner davor musste beiseite: Was er enthielt, gilt nicht mehr, es muss neu eingerichtet werden
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub moved: bool,
    #[serde(flatten)]
    pub unknown: serde_json::Map<String, serde_json::Value>,
}

/// Was diese Fassung nicht kennt, kann ein Schlüssel sein: davon nur die Anzahl.
impl fmt::Debug for Kept {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Kept")
            .field("server", &self.server)
            .field("key", &self.key)
            .field("config", &self.config)
            .field("config_hash", &self.config_hash)
            .field("policy", &self.policy)
            .field("policy_etag", &self.policy_etag)
            .field("candidates", &self.candidates)
            .field("moved", &self.moved)
            .field("unknown", &self.unknown.len())
            .finish()
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Broken {
    /// Die Datei ist da, aber nicht zu lesen: Sie bleibt, wie sie ist
    Unreadable,
    Content,
}

/// Ein Name, den niemand vorhersagen und vorher belegen kann
pub fn any_name() -> String {
    use std::hash::{BuildHasher, RandomState};
    format!("{:016x}", RandomState::new().hash_one(std::process::id()))
}

/// Was der Tunnel sich merkt. Eine eigene Datei: Ein Abruf, der noch läuft, hält weder Verbinden noch Trennen auf.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Memory {
    /// Jemand hat verbunden und seitdem nicht getrennt. Das Ende der App, ein Neustart oder ein Update zählen nicht als Trennen.
    pub on: bool,
    /// Unter dieser Adresse hat der Server zuletzt geantwortet
    #[serde(skip_serializing_if = "Option::is_none")]
    pub answered: Option<(String, IpAddr)>,
    /// Dasselbe für den GateControl-Server
    #[serde(skip_serializing_if = "Option::is_none")]
    pub server: Option<(String, IpAddr)>,
    /// Die Person will die Sperre
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub kill_switch: bool,
    /// Nicht von selbst verbinden, wenn der Dienst beginnt
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub no_boot: bool,
    /// „Ausschalten nur mit Administratorrechten“
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub admin_only: bool,
    /// Nur diese Ziele durch den Tunnel, je Zeile eines
    #[serde(skip_serializing_if = "Option::is_none")]
    pub targets: Option<String>,
    /// Der Notausgang hat sie ausgesetzt
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub suspended: bool,
    /// Die Route zum Server, die der Dienst gesetzt hat
    #[serde(skip_serializing_if = "Option::is_none")]
    pub route: Option<Beside>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Leads {
    #[default]
    App,
    Service,
}

#[derive(Default, Serialize, Deserialize)]
struct Lead {
    leads: Leads,
}

#[derive(Clone)]
pub struct Store {
    dir: PathBuf,
}

impl Store {
    pub fn new(dir: &Path) -> Store {
        Store { dir: dir.to_path_buf() }
    }

    /// Keine Datei heißt: noch nichts eingerichtet. Eine beschädigte ist etwas anderes.
    pub fn load(&self) -> Result<Kept, Broken> {
        self.read(FILE)
    }

    /// Nicht zu lesen heißt: nichts gemerkt
    pub fn memory(&self) -> Memory {
        self.read(MEMORY).unwrap_or_default()
    }

    pub fn remember(&self, m: &Memory) -> std::io::Result<()> {
        self.write(MEMORY, m)
    }

    /// Wer das VPN führt. Keine oder eine unbrauchbare Angabe: die App, wie vor dem Dienst. Nicht zu lesen ist etwas anderes.
    pub fn lead(&self) -> Result<Leads, Broken> {
        match self.read::<Lead>(LEAD) {
            Err(Broken::Content) => Ok(Leads::App),
            r => r.map(|l| l.leads),
        }
    }

    pub fn set_lead(&self, leads: Leads) -> std::io::Result<()> {
        self.write(LEAD, &Lead { leads })
    }

    /// Solange jemand diese Datei allein geöffnet hält, schaltet nur er.
    pub fn seat(&self) -> PathBuf {
        self.dir.join("lead.lock")
    }

    fn read<T: Default + DeserializeOwned>(&self, name: &str) -> Result<T, Broken> {
        let f = match std::fs::File::open(self.dir.join(name)) {
            Ok(f) => f,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(T::default()),
            Err(_) => return Err(Broken::Unreadable),
        };
        let mut b = Vec::new();
        f.take(LARGEST + 1).read_to_end(&mut b).map_err(|_| Broken::Unreadable)?;
        if b.len() as u64 > LARGEST {
            return Err(Broken::Content);
        }
        serde_json::from_slice(&b).map_err(|_| Broken::Content)
    }

    /// Eine beschädigte Datei beiseite, damit neu eingerichtet werden kann. Gelöscht wird sie nicht, und bis dahin steht an ihrer Stelle,
    /// dass hier etwas war.
    pub fn set_aside(&self) -> std::io::Result<Kept> {
        std::fs::copy(self.dir.join(FILE), self.dir.join(format!("state.broken-{}", any_name())))?;
        let k = Kept { moved: true, ..Kept::default() };
        self.save(&k).map(|()| k)
    }

    pub fn save(&self, k: &Kept) -> std::io::Result<()> {
        self.write(FILE, k)
    }

    /// Erst vollständig daneben, dann an die Stelle der alten: Zu jeder Zeit ist eine ganze Datei da.
    fn write(&self, name: &str, k: &impl Serialize) -> std::io::Result<()> {
        let all = serde_json::to_vec(k)?;
        if all.len() as u64 > LARGEST {
            return Err(ErrorKind::InvalidData.into()); // `load` nähme es nicht mehr
        }
        let next = self.dir.join(format!("{name}.new"));
        let mut f = std::fs::File::create(&next)?;
        f.write_all(&all)?;
        f.sync_all()?;
        drop(f);
        std::fs::rename(next, self.dir.join(name))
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
    fn who_leads() {
        let d = Dir::new("lead");
        let s = Store::new(&d.0);
        assert_eq!(s.lead(), Ok(Leads::App), "wie vor dem Dienst");
        s.set_lead(Leads::Service).unwrap();
        assert_eq!(std::fs::read_to_string(d.0.join("lead.json")).unwrap(), r#"{"leads":"service"}"#);
        assert_eq!(s.lead(), Ok(Leads::Service));
        for other in ["", "{", "[]", r#"{"leads":"x"}"#, "null"] {
            std::fs::write(d.0.join("lead.json"), other).unwrap();
            assert_eq!(s.lead(), Ok(Leads::App), "{other}");
        }
        std::fs::remove_file(d.0.join("lead.json")).unwrap();
        std::fs::create_dir(d.0.join("lead.json")).unwrap();
        assert_eq!(s.lead(), Err(Broken::Unreadable), "nicht zu lesen ist keine Antwort");
    }

    #[test]
    fn keeps_and_replaces() {
        let d = Dir::new("keeps");
        let s = Store::new(&d.0);
        assert_eq!(s.load(), Ok(Kept::default()));
        s.save(&kept()).unwrap();
        // ein Rest von einem Abbruch beim Schreiben stört nicht, und er zählt nie
        std::fs::write(d.0.join("state.json.new"), b"{\"server\":\"htt").unwrap();
        assert_eq!(s.load(), Ok(kept()));
        let other = Kept { config: Some(Secret("[Interface]".into())), ..kept() };
        s.save(&other).unwrap();
        assert_eq!(s.load(), Ok(other));
        assert!(!d.0.join("state.json.new").exists());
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
        let mut k = kept();
        k.unknown.insert("later_geheim".into(), "geheim-3".into());
        let said = format!("{k:?}");
        assert!(!said.contains("geheim") && said.contains("unknown: 1"), "{said}");
    }

    #[test]
    fn what_could_not_be_read_again_is_not_written() {
        let d = Dir::new("large");
        let s = Store::new(&d.0);
        s.save(&kept()).unwrap();
        let large = Kept { config: Some(Secret("x".repeat(LARGEST as usize))), ..kept() };
        assert!(s.save(&large).is_err());
        assert_eq!((s.load(), d.0.join("state.json.new").exists()), (Ok(kept()), false));
    }

    #[test]
    fn a_broken_one_can_be_set_aside() {
        let d = Dir::new("aside");
        let s = Store::new(&d.0);
        std::fs::write(d.0.join(FILE), "{").unwrap();
        let k = s.set_aside().unwrap();
        assert!(k.moved && s.load() == Ok(k));
        let aside = std::fs::read_dir(&d.0).unwrap().map(|e| e.unwrap().path()).find(|p| p.to_string_lossy().contains("broken-")).unwrap();
        assert_eq!(std::fs::read(aside).unwrap(), b"{");
        assert_ne!(any_name(), any_name());
    }
}
