//! Der Zugang des Dienstes: einrichten, den Schlüssel erneuern, Konfiguration und Richtlinie abrufen. Keine Ablehnung und kein
//! Fehler nimmt etwas weg, was schon gilt.

use crate::conf::{self, Conf};
use crate::store::{Candidate, Kept, Policy, Secret, Store};
use serde::Deserialize;
use std::net::{IpAddr, Ipv6Addr};

pub struct Answer {
    pub status: u16,
    pub etag: Option<String>,
    pub body: Vec<u8>,
}

/// Es kam keine Antwort, die zählt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NoAnswer {
    /// Nicht erreichbar, abgebrochen, zu groß
    Network,
    /// Das Zertifikat passt nicht
    Certificate,
}

/// `GET`, ohne Weiterleitungen zu folgen. `path` beginnt mit `/`.
pub trait Ask: Send + Sync {
    fn get(&self, server: &str, path: &str, key: &Secret, etag: Option<&str>) -> Result<Answer, NoAnswer>;
}

/// Warum es nicht ging. Die Namen gehören zum Protokoll.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Why {
    Invalid,
    NotSetUp,
    Unreachable,
    Certificate,
    /// Der Server kennt den Schlüssel nicht (mehr)
    Refused,
    /// Dem Gerät fehlt das Recht, oder die App muss sich erst neu an den PC binden
    Forbidden,
    /// Gerät oder Konto ausgeschaltet
    Off,
    /// Der Server hat etwas geschickt, was keine gültige Antwort ist
    Answer,
    /// Der Schlüssel gehört zu einem anderen Gerät, oder es hat neue WireGuard-Schlüssel: nur mit `setup`
    OtherDevice,
    /// Ließ sich nicht speichern
    Store,
}

impl Why {
    pub fn code(self) -> &'static str {
        match self {
            Why::Invalid => "invalid",
            Why::NotSetUp => "not_set_up",
            Why::Unreachable => "unreachable",
            Why::Certificate => "certificate",
            Why::Refused => "refused",
            Why::Forbidden => "forbidden",
            Why::Off => "off",
            Why::Answer => "answer",
            Why::OtherDevice => "other_device",
            Why::Store => "store",
        }
    }
}

/// Nur https, ein Name oder eine Adresse, auf Wunsch ein Port. → einheitlich geschrieben
pub fn origin(text: &str) -> Option<String> {
    let rest = text.strip_prefix("https://")?;
    let rest = rest.strip_suffix('/').unwrap_or(rest);
    let (host, port) = match rest.rsplit_once(':') {
        Some((h, p)) if !p.ends_with(']') => (h, Some(p)),
        _ => (rest, None),
    };
    let port = match port {
        None | Some("443") => None,
        Some(p) => {
            let n: u16 = p.parse().ok().filter(|n| *n > 0)?;
            (n.to_string() == p).then_some(Some(n))?
        }
    };
    let host = match host.strip_prefix('[') {
        Some(v6) => format!("[{}]", v6.strip_suffix(']')?.parse::<Ipv6Addr>().ok()?),
        None if host.parse::<IpAddr>().is_ok_and(|a| a.is_ipv4()) => host.to_string(),
        None if conf::is_name(host) => host.to_ascii_lowercase(),
        None => return None,
    };
    Some(port.map_or_else(|| format!("https://{host}"), |p| format!("https://{host}:{p}")))
}

/// `gcs_` und 64 Ziffern in Hex, wie ihn der Server ausgibt
pub fn is_key(text: &str) -> bool {
    text.strip_prefix("gcs_").is_some_and(|h| h.len() == 64 && h.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
}

#[derive(Deserialize)]
struct ConfigAnswer {
    updated: Option<bool>,
    config: Option<String>,
    hash: Option<String>,
}

#[derive(Deserialize)]
struct PolicyAnswer {
    policy: PolicyFields,
}

/// Ein fehlender oder unbekannter Wert ist keine gültige Antwort: Dann gilt die bisherige Richtlinie weiter.
#[derive(Deserialize)]
struct PolicyFields {
    #[serde(rename = "killSwitch")]
    kill_switch: KillSwitch,
    #[serde(rename = "autoConnect")]
    auto_connect: AutoConnect,
    /// Was Windows kann: `off` (alles durch den Tunnel) und `include`. Fehlt es oder ist es unbrauchbar, ist beides erlaubt, wie in der
    /// App (src/utils/client-policy.js).
    #[serde(rename = "splitTunnelModes", default)]
    modes: serde_json::Value,
}

fn no_targets(modes: &serde_json::Value) -> bool {
    let has = |m: &str| modes.as_array().is_some_and(|all| all.iter().any(|x| x == m));
    !has("include") && (has("off") || has("exclude"))
}

#[derive(Deserialize, PartialEq)]
#[serde(rename_all = "snake_case")]
enum KillSwitch {
    User,
    Required,
}

#[derive(Deserialize, PartialEq)]
#[serde(rename_all = "snake_case")]
enum AutoConnect {
    User,
    /// Verbindet von selbst, trennen darf man
    Required,
    AlwaysOn,
}

/// Ein kurzer Text aus Zeichen, die in eine Adresse oder Kopfzeile passen
fn short(s: Option<String>) -> Option<String> {
    s.filter(|s| (1..=200).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_graphic() && !matches!(b, b'&' | b'#' | b'%' | b'?' | b'+')))
}

fn refusal(a: &Answer) -> Why {
    match a.status {
        401 => Why::Refused,
        403 => Why::Forbidden,
        503 if String::from_utf8_lossy(&a.body).contains("_disabled") => Why::Off,
        _ => Why::Unreachable,
    }
}

/// Mit diesem Schlüssel wird es nichts mehr. Alles andere sagt nicht, dass er nicht gilt: Antwortet der Server mit etwas, das diese
/// Fassung nicht versteht, hat er ihn sogar angenommen, und der davor gilt nicht mehr.
fn dead(w: Why) -> bool {
    matches!(w, Why::Refused | Why::OtherDevice | Why::Invalid)
}

/// So viele Schlüssel dürfen auf eine Antwort warten
const MOST: usize = 4;

/// Was sich geändert hat
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Changed {
    pub config: bool,
    pub policy: bool,
}

pub struct Access<A> {
    ask: A,
    store: Store,
    kept: Kept,
}

impl<A: Ask> Access<A> {
    pub fn new(ask: A, store: Store, kept: Kept) -> Self {
        Access { ask, store, kept }
    }

    pub fn kept(&self) -> &Kept {
        &self.kept
    }

    pub fn store(&self) -> &Store {
        &self.store
    }

    /// Die geltende Konfiguration. None: keine, oder eine, die diese Fassung nicht lesen kann.
    pub fn conf(&self) -> Option<Conf> {
        self.kept.config.as_ref().filter(|_| self.is_set_up()).and_then(|t| conf::parse(&t.0).ok())
    }

    pub fn is_set_up(&self) -> bool {
        self.kept.server.is_some() && self.kept.key.is_some() && self.kept.config.is_some()
    }

    /// Erst speichern, dann gilt es auch hier.
    fn keep(&mut self, k: Kept) -> Result<(), Why> {
        self.store.save(&k).map_err(|_| Why::Store)?;
        self.kept = k;
        Ok(())
    }

    /// Ein neuer Zugang, nur von einem Administrator. Es gilt alles neue oder nichts.
    pub fn set_up(&mut self, server: &str, key: &str) -> Result<(), Why> {
        let server = origin(server).ok_or(Why::Invalid)?;
        self.attempt(server, key, true)
    }

    /// Ein neuer Schlüssel für dasselbe Gerät am schon eingerichteten Server
    pub fn renew(&mut self, key: &str) -> Result<(), Why> {
        if !self.is_set_up() {
            return Err(Why::NotSetUp);
        }
        let server = self.kept.server.clone().ok_or(Why::NotSetUp)?;
        self.attempt(server, key, false)
    }

    fn attempt(&mut self, server: String, key: &str, set_up: bool) -> Result<(), Why> {
        if !is_key(key) {
            return Err(Why::Invalid);
        }
        // Nur am eingerichteten Server bleibt er liegen, wenn es nicht klappt; an einem anderen hat noch nichts gegolten
        let same_server = self.kept.server.as_deref() == Some(&server);
        let c = Candidate { server, key: Secret(key.into()), set_up };
        if same_server && self.kept.candidates.len() >= MOST && !self.kept.candidates.contains(&c) {
            // voll: Erst muss sich zeigen, ob einer davon gilt. Ohne Antwort vom Server ginge es mit dem neuen auch nicht.
            let (_, why) = self.sort_out()?;
            if self.kept.candidates.len() >= MOST {
                return Err(why.unwrap_or(Why::Unreachable));
            }
        }
        self.keep(Kept { candidates: self.others(&c).chain([c.clone()]).collect(), ..self.kept.clone() })?;
        let r = self.try_out(&c);
        if r.is_err_and(|w| dead(w) || !same_server) {
            self.keep(Kept { candidates: self.others(&c).collect(), ..self.kept.clone() })?;
        }
        r
    }

    fn others(&self, c: &Candidate) -> impl Iterator<Item = Candidate> + use<A> {
        let c = c.clone();
        self.kept.candidates.clone().into_iter().filter(move |o| (&o.server, &o.key) != (&c.server, &c.key))
    }

    /// Gilt einer der Anwärter? Der neueste zuerst: Ist er am Server schon benutzt worden, gilt keiner davor mehr.
    /// Ok(Some): Er ist übernommen. Ok(None): keiner, und warum der neueste nicht, der noch liegen bleibt.
    fn sort_out(&mut self) -> Result<(Option<Changed>, Option<Why>), Why> {
        let mut first = None;
        for c in self.kept.candidates.clone().into_iter().rev() {
            let before = self.kept.clone();
            match self.try_out(&c) {
                Ok(()) => return Ok((Some(Changed { config: self.kept.config != before.config, policy: self.kept.policy != before.policy }), None)),
                Err(w) if dead(w) => self.keep(Kept { candidates: self.others(&c).collect(), ..self.kept.clone() })?,
                Err(w) => first = first.or(Some(w)),
            }
        }
        Ok((None, first))
    }

    fn try_out(&mut self, c: &Candidate) -> Result<(), Why> {
        let (config, hash) = self.config(&c.server, &c.key)?;
        let parsed = conf::parse(&config).map_err(|_| Why::Answer)?;
        if !c.set_up {
            let now = self.kept.config.as_ref().and_then(|t| conf::parse(&t.0).ok()).ok_or(Why::OtherDevice)?;
            // derselbe private heißt: derselbe öffentliche Schlüssel, also dasselbe Gerät
            if now.private_key != parsed.private_key {
                return Err(Why::OtherDevice);
            }
        }
        let (policy, policy_etag) = self.policy(&c.server, &c.key, None)?.ok_or(Why::Answer)?;
        self.keep(Kept {
            server: Some(c.server.clone()),
            key: Some(c.key.clone()),
            config: Some(Secret(config)),
            config_hash: hash,
            policy: Some(policy),
            policy_etag,
            candidates: Vec::new(),
            moved: false,
            unknown: self.kept.unknown.clone(),
        })
    }

    /// Hat sich am Server etwas geändert? Liegen gebliebene Anwärter kommen zuerst dran.
    pub fn look(&mut self) -> Result<Changed, Why> {
        let waiting = match self.sort_out()? {
            (Some(changed), _) => return Ok(changed),
            (None, w) => w,
        };
        // Gilt auch der alte nicht mehr, liegt es am neuen: was mit ihm ist, hilft weiter
        self.look_with_the_key().map_err(|w| if w == Why::Refused { waiting.unwrap_or(w) } else { w })
    }

    fn look_with_the_key(&mut self) -> Result<Changed, Why> {
        let (Some(server), Some(key), true) = (self.kept.server.clone(), self.kept.key.clone(), self.is_set_up()) else { return Err(Why::NotSetUp) };
        let mut next = self.kept.clone();
        let mut changed = Changed::default();

        // Die Richtlinie zuerst: Sie gilt auch, wenn die neue Konfiguration nicht zu gebrauchen ist
        if let Some((policy, etag)) = self.policy(&server, &key, self.kept.policy_etag.as_deref())? {
            changed.policy = next.policy != Some(policy);
            (next.policy, next.policy_etag) = (Some(policy), etag);
        }
        let path = match self.kept.config_hash.as_ref().filter(|_| self.conf().is_some()) {
            Some(h) => format!("/api/v1/client/config/check?hash={h}"),
            None => "/api/v1/client/config/check".into(),
        };
        let got = self.json::<ConfigAnswer>(&server, &path, &key, None);
        let bad = match got {
            Ok(Some((ConfigAnswer { updated: Some(false), .. }, _))) => None,
            Ok(Some((ConfigAnswer { config: Some(text), hash, .. }, _))) if conf::parse(&text).is_ok() => {
                changed.config = next.config.as_ref().map(|c| &c.0) != Some(&text);
                (next.config, next.config_hash) = (Some(Secret(text)), short(hash));
                None
            }
            Ok(_) => Some(Why::Answer),
            Err(w) => Some(w),
        };
        if next != self.kept {
            self.keep(next)?;
        }
        bad.map_or(Ok(changed), Err)
    }

    fn config(&self, server: &str, key: &Secret) -> Result<(String, Option<String>), Why> {
        let (a, _) = self.json::<ConfigAnswer>(server, "/api/v1/client/config", key, None)?.ok_or(Why::Answer)?;
        Ok((a.config.ok_or(Why::Answer)?, short(a.hash)))
    }

    /// None: unverändert
    fn policy(&self, server: &str, key: &Secret, etag: Option<&str>) -> Result<Option<(Policy, Option<String>)>, Why> {
        Ok(self.json::<PolicyAnswer>(server, "/api/v1/client/policy", key, etag)?.map(|(a, etag)| {
            let p = a.policy;
            (
                Policy {
                    always_on: p.auto_connect == AutoConnect::AlwaysOn,
                    boot: p.auto_connect != AutoConnect::User,
                    kill_switch: p.kill_switch == KillSwitch::Required,
                    no_targets: no_targets(&p.modes),
                },
                short(etag),
            )
        }))
    }

    /// None: 304
    fn json<T: for<'de> Deserialize<'de>>(&self, server: &str, path: &str, key: &Secret, etag: Option<&str>) -> Result<Option<(T, Option<String>)>, Why> {
        let a = self.ask.get(server, path, key, etag).map_err(|n| match n {
            NoAnswer::Network => Why::Unreachable,
            NoAnswer::Certificate => Why::Certificate,
        })?;
        match a.status {
            200 => serde_json::from_slice(&a.body).map(|v| Some((v, a.etag))).map_err(|_| Why::Answer),
            304 if etag.is_some() => Ok(None),
            _ => Err(refusal(&a)),
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn when_everything_has_to_go_through() {
        for (modes, all) in [
            (r#"["off"]"#, true),
            (r#"["off","exclude"]"#, true),
            (r#"["exclude"]"#, true),
            (r#"["include"]"#, false),
            (r#"["off","include"]"#, false),
            ("[]", false),
            (r#"["x"]"#, false),
            ("null", false),
            (r#""off""#, false),
        ] {
            assert_eq!(super::no_targets(&serde_json::from_str(modes).unwrap()), all, "{modes}");
        }
    }

    use super::*;
    use std::collections::VecDeque;
    use std::path::PathBuf;
    use std::sync::{Arc, Mutex};

    const S: &str = "https://gc.example.com";
    const K1: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
    const K2: &str = "AQECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";

    fn key(c: char) -> String {
        format!("gcs_{}", c.to_string().repeat(64))
    }

    fn wg(private: &str, ip: &str) -> String {
        format!("[Interface]\nPrivateKey = {private}\nAddress = {ip}/32\n[Peer]\nPublicKey = {K1}\nEndpoint = vpn.example.com:51820\nAllowedIPs = 0.0.0.0/0\n")
    }

    type Reply = Result<(u16, String), NoAnswer>;

    /// Antwortet der Reihe nach und merkt sich, was gefragt wurde und was dabei schon gespeichert war.
    #[derive(Clone)]
    struct Fake {
        replies: Arc<Mutex<VecDeque<Reply>>>,
        asked: Arc<Mutex<Vec<(String, Kept)>>>,
        dir: PathBuf,
    }

    impl Ask for Fake {
        fn get(&self, server: &str, path: &str, key: &Secret, etag: Option<&str>) -> Result<Answer, NoAnswer> {
            let on_disk = Store::new(&self.dir).load().unwrap();
            self.asked.lock().unwrap().push((format!("{server}{path} {} {}", &key.0[..5], etag.unwrap_or("-")), on_disk));
            let (status, body) = self.replies.lock().unwrap().pop_front().unwrap_or(Err(NoAnswer::Network))?;
            Ok(Answer { status, etag: (status == 200).then(|| "\"v1\"".into()), body: body.into_bytes() })
        }
    }

    struct T {
        a: Access<Fake>,
        f: Fake,
    }

    impl Drop for T {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.f.dir);
        }
    }

    impl T {
        fn new() -> T {
            static N: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
            let n = N.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let dir = std::env::temp_dir().join(format!("gc-vpn-access-{}-{n}", std::process::id()));
            std::fs::create_dir(&dir).unwrap();
            let f = Fake { replies: Arc::default(), asked: Arc::default(), dir: dir.clone() };
            T { a: Access::new(f.clone(), Store::new(&dir), Kept::default()), f }
        }
        /// Schon eingerichtet, mit dem ersten Schlüssel
        fn ready() -> T {
            let mut t = T::new();
            t.says([config(&wg(K1, "10.8.0.2"), "h1"), policy("user", "user")]);
            t.a.set_up(S, &key('a')).unwrap();
            t.f.asked.lock().unwrap().clear();
            t
        }
        fn says(&self, r: impl IntoIterator<Item = Reply>) {
            *self.f.replies.lock().unwrap() = r.into_iter().collect();
        }
        fn asked(&self) -> Vec<String> {
            self.f.asked.lock().unwrap().iter().map(|(a, _)| a.clone()).collect()
        }
        /// Der Dienst endet und startet neu: Es zählt nur, was auf der Platte steht.
        fn again(&mut self) {
            let s = Store::new(&self.f.dir);
            let k = s.load().unwrap();
            self.a = Access::new(self.f.clone(), s, k);
        }
        fn waiting(&self) -> Vec<String> {
            self.on_disk().candidates.into_iter().map(|c| c.key.0).collect()
        }
        fn on_disk(&self) -> Kept {
            Store::new(&self.f.dir).load().unwrap()
        }
    }

    fn config(text: &str, hash: &str) -> Reply {
        Ok((200, serde_json::json!({ "ok": true, "config": text, "hash": hash, "updated": true, "peerName": "x" }).to_string()))
    }
    fn policy(kill: &str, auto: &str) -> Reply {
        Ok((200, serde_json::json!({ "ok": true, "version": "v1", "policy": { "killSwitch": kill, "autoConnect": auto, "lockServer": false } }).to_string()))
    }
    fn same() -> Reply {
        Ok((200, r#"{"ok":true,"updated":false}"#.into()))
    }
    fn status(n: u16) -> Reply {
        Ok((n, r#"{"ok":false,"code":"x"}"#.into()))
    }

    #[test]
    fn addresses_of_servers() {
        for (text, want) in [
            ("https://GC.example.com", "https://gc.example.com"),
            ("https://gc.example.com/", "https://gc.example.com"),
            ("https://gc.example.com:443", "https://gc.example.com"),
            ("https://gc.example.com:8443", "https://gc.example.com:8443"),
            ("https://192.0.2.1", "https://192.0.2.1"),
            ("https://[2001:DB8::1]", "https://[2001:db8::1]"),
            ("https://[2001:db8::1]:8443/", "https://[2001:db8::1]:8443"),
        ] {
            assert_eq!(origin(text).as_deref(), Some(want), "{text}");
        }
        for text in [
            "http://gc.example.com",
            "gc.example.com",
            "https://",
            "https://a b",
            "https://gc.example.com/x",
            "https://u:p@gc.example.com",
            "https://u@gc.example.com",
            "https://gc.example.com?x",
            "https://gc.example.com#x",
            "https://gc.example.com:0",
            "https://gc.example.com:08443",
            "https://gc.example.com:99999",
            "https://gc.example.com:",
            "https://2001:db8::1",
            "https://[::1",
            "https://1.2.3",
            "https://gc.example.com\\x",
            "HTTPS://gc.example.com",
        ] {
            assert_eq!(origin(text), None, "{text}");
        }
        assert!(is_key(&key('0')));
        for k in ["", "gcs_", "gc_x", &key('A'), &key('a')[..67], &format!("{}a", key('a')), &format!("{}\r", &key('a')[..67])] {
            assert!(!is_key(k), "{k}");
        }
    }

    #[test]
    fn set_up_keeps_all_or_nothing() {
        let mut t = T::new();
        t.says([config(&wg(K1, "10.8.0.2"), "h1"), policy("required", "always_on")]);
        assert_eq!(t.a.set_up("https://GC.example.com/", &key('a')), Ok(()));
        assert!(t.a.is_set_up());
        assert_eq!(t.asked(), [format!("{S}/api/v1/client/config gcs_a -"), format!("{S}/api/v1/client/policy gcs_a -")]);
        let k = t.on_disk();
        assert_eq!(
            (k.server.as_deref(), k.policy, k.policy_etag.as_deref(), k.config_hash.as_deref()),
            (Some(S), Some(Policy { always_on: true, boot: true, kill_switch: true, no_targets: false }), Some("\"v1\""), Some("h1"))
        );
        assert!(k.candidates.is_empty());

        for (replies, why) in [
            (vec![status(401)], Why::Refused),
            (vec![status(403)], Why::Forbidden),
            (vec![Ok((503, r#"{"code":"device_disabled"}"#.into()))], Why::Off),
            (vec![status(503)], Why::Unreachable),
            (vec![status(302)], Why::Unreachable),
            (vec![status(304)], Why::Unreachable),
            (vec![Err(NoAnswer::Certificate)], Why::Certificate),
            (vec![Ok((200, "<html>".into()))], Why::Answer),
            (vec![config("[Interface]\nPostUp = calc", "h")], Why::Answer),
            (vec![config(&wg(K2, "10.8.0.3"), "h"), status(500)], Why::Unreachable),
            (vec![config(&wg(K2, "10.8.0.3"), "h"), policy("maybe", "user")], Why::Answer),
            (vec![config(&wg(K2, "10.8.0.3"), "h"), Ok((200, r#"{"policy":{}}"#.into()))], Why::Answer),
        ] {
            t.says(replies);
            assert_eq!(t.a.set_up("https://other.example.com", &key('b')), Err(why));
            assert_eq!((t.on_disk(), t.a.kept()), (k.clone(), &k), "{why:?}");
        }
        t.says([]);
        let n = t.asked().len();
        assert_eq!((t.a.set_up("http://x", &key('b')), t.a.set_up(S, "gc_x")), (Err(Why::Invalid), Err(Why::Invalid)));
        assert_eq!(t.asked().len(), n);
    }

    #[test]
    fn the_new_key_is_kept_before_it_is_used() {
        let mut t = T::ready();
        t.says([config(&wg(K1, "10.8.0.2"), "h1"), policy("user", "user")]);
        assert_eq!(t.a.renew(&key('b')), Ok(()));
        for (_, on_disk) in t.f.asked.lock().unwrap().iter() {
            assert_eq!(on_disk.candidates.iter().map(|c| c.key.0.clone()).collect::<Vec<_>>(), [key('b')]);
            assert_eq!(on_disk.key, Some(Secret(key('a'))));
        }
        assert_eq!((t.on_disk().key, t.on_disk().candidates), (Some(Secret(key('b'))), vec![]));
    }

    #[test]
    fn an_answer_that_got_lost_does_not_lock_out() {
        // ausprobiert, am Server gilt der alte nicht mehr, aber die Antwort kam nicht an; dann endet der Dienst
        for lost in [vec![], vec![config(&wg(K1, "10.8.0.2"), "h1")]] {
            let mut t = T::ready();
            t.says(lost);
            assert_eq!(t.a.renew(&key('b')), Err(Why::Unreachable));
            t.again();
            t.says([config(&wg(K1, "10.8.0.9"), "h2"), policy("user", "user")]);
            assert_eq!(t.a.look(), Ok(Changed { config: true, policy: false }));
            assert_eq!((t.on_disk().key, t.on_disk().candidates), (Some(Secret(key('b'))), vec![]));
        }
        // der Server kennt ihn nicht: Der bisherige gilt weiter
        let mut t = T::ready();
        t.says([]);
        assert_eq!(t.a.renew(&key('b')), Err(Why::Unreachable));
        t.says([status(401), Ok((304, String::new())), same()]);
        assert_eq!(t.a.look(), Ok(Changed::default()));
        assert_eq!((t.on_disk().key, t.on_disk().candidates), (Some(Secret(key('a'))), vec![]));
        // und solange niemand antwortet, bleibt er liegen
        assert_eq!(t.a.renew(&key('c')), Err(Why::Unreachable));
        t.says([Err(NoAnswer::Network), Ok((304, String::new())), same()]);
        assert_eq!(t.a.look(), Ok(Changed::default()));
        assert_eq!(t.waiting(), [key('c')]);
    }

    #[test]
    fn setting_up_goes_on_after_a_crash() {
        // ein anderes Gerät an einem anderen Server; der Dienst endet, während er ausprobiert
        for mut t in [T::new(), T::ready()] {
            let c = Candidate { server: "https://new.example.com".into(), key: Secret(key('b')), set_up: true };
            t.a.keep(Kept { candidates: vec![c], ..t.a.kept().clone() }).unwrap();
            t.again();
            t.says([config(&wg(K2, "10.9.0.2"), "h7"), policy("user", "user")]);
            assert_eq!(t.a.look().map(|c| c.config), Ok(true));
            let k = t.on_disk();
            assert_eq!((k.server.as_deref(), k.key, k.candidates), (Some("https://new.example.com"), Some(Secret(key('b'))), vec![]));
        }
    }

    #[test]
    fn renewing_is_for_the_same_device_only() {
        let mut t = T::new();
        assert_eq!(t.a.renew(&key('b')), Err(Why::NotSetUp));
        let mut t = T::ready();
        let before = t.on_disk();
        t.says([config(&wg(K2, "10.8.0.2"), "h9"), policy("user", "user")]);
        assert_eq!(t.a.renew(&key('b')), Err(Why::OtherDevice));
        assert_eq!(t.on_disk(), before);
        // liegt so einer noch da, wird auch er nicht übernommen
        t.a.keep(Kept { candidates: vec![Candidate { server: S.into(), key: Secret(key('b')), set_up: false }], ..before.clone() }).unwrap();
        t.says([config(&wg(K2, "10.8.0.2"), "h9"), Ok((304, String::new())), same()]);
        assert_eq!(t.a.look(), Ok(Changed::default()));
        assert_eq!(t.on_disk(), before);
        // mit Administratorrechten geht es
        t.says([config(&wg(K2, "10.8.0.2"), "h9"), policy("user", "user")]);
        assert_eq!(t.a.set_up(S, &key('b')), Ok(()));
    }

    #[test]
    fn a_key_that_may_be_valid_is_not_lost() {
        // b gilt am Server schon, nur die Antwort ging verloren; dann kommt ein unbrauchbarer
        let mut t = T::ready();
        t.says([Err(NoAnswer::Network)]);
        assert_eq!(t.a.renew(&key('b')), Err(Why::Unreachable));
        t.says([status(401)]);
        assert_eq!((t.a.renew(&key('c')), t.waiting()), (Err(Why::Refused), vec![key('b')]));
        t.says([config(&wg(K1, "10.8.0.2"), "h1"), policy("user", "user")]);
        assert!(t.a.look().is_ok());
        assert_eq!((t.on_disk().key, t.waiting()), (Some(Secret(key('b'))), vec![]));

        // angenommen, aber die Antwort versteht diese Fassung nicht, oder das Gerät ist gerade aus
        let off = || Ok((503, r#"{"ok":false,"code":"device_disabled"}"#.to_string()));
        for (says, why) in [
            (vec![config(&wg(K1, "10.8.0.2"), "h1"), policy("new", "user")], Why::Answer),
            (vec![config(&format!("{}New = 1\n", wg(K1, "10.8.0.2")), "h1")], Why::Answer),
            (vec![off()], Why::Off),
            (vec![status(403)], Why::Forbidden),
        ] {
            let mut t = T::ready();
            t.says(says.iter().cloned());
            assert_eq!((t.a.renew(&key('b')), t.waiting()), (Err(why), vec![key('b')]));
            assert_eq!(t.on_disk().key, Some(Secret(key('a'))), "was gilt, gilt weiter");
            // der alte gilt am Server nicht mehr: gesagt wird, woran es mit dem neuen liegt
            t.says(says.into_iter().chain([status(401)]));
            assert_eq!(t.a.look(), Err(why));
            t.says([config(&wg(K1, "10.8.0.2"), "h1"), policy("required", "user")]);
            assert_eq!(t.a.look(), Ok(Changed { config: false, policy: true }));
            assert_eq!((t.on_disk().key, t.waiting()), (Some(Secret(key('b'))), vec![]));
        }
    }

    #[test]
    fn only_so_many_keys_wait() {
        let mut t = T::ready();
        for (i, c) in "bcdebf".chars().enumerate() {
            t.says((0..9).map(|_| Err(NoAnswer::Network)));
            assert_eq!(t.a.renew(&key(c)), Err(Why::Unreachable), "{i}");
        }
        assert_eq!(t.waiting(), [key('c'), key('d'), key('e'), key('b')], "der erste ist nicht verdrängt, f kam nicht mehr dazu");
        t.says((0..4).map(|_| status(403)));
        assert_eq!(t.a.renew(&key('f')), Err(Why::Forbidden), "der Server antwortet ja");
        // der Server antwortet wieder: der neueste zuerst, die ungültigen fallen weg
        t.f.asked.lock().unwrap().clear();
        t.says([status(401), status(401), config(&wg(K1, "10.8.0.2"), "h1"), policy("user", "user")]);
        assert!(t.a.look().is_ok());
        assert_eq!(t.asked().iter().map(|a| a.split(' ').nth(1).unwrap().to_string()).collect::<Vec<_>>(), ["gcs_b", "gcs_e", "gcs_d", "gcs_d"]);
        assert_eq!((t.on_disk().key, t.waiting()), (Some(Secret(key('d'))), vec![]));
    }

    #[test]
    fn looks_for_changes() {
        let mut t = T::ready();
        t.says([Ok((304, String::new())), same()]);
        assert_eq!(t.a.look(), Ok(Changed::default()));
        assert_eq!(t.asked(), [format!("{S}/api/v1/client/policy gcs_a \"v1\""), format!("{S}/api/v1/client/config/check?hash=h1 gcs_a -")]);
        // das Gerät hat am Server neue WireGuard-Schlüssel: mit demselben Zugang ist das in Ordnung
        t.says([policy("required", "user"), config(&wg(K2, "10.8.0.2"), "h2")]);
        assert_eq!(t.a.look(), Ok(Changed { config: true, policy: true }));
        assert_eq!(
            (t.on_disk().config_hash, t.on_disk().policy),
            (Some("h2".into()), Some(Policy { always_on: false, boot: false, kill_switch: true, no_targets: false }))
        );

        // nichts davon nimmt etwas weg, was schon gilt
        let before = t.on_disk();
        for (replies, why) in [
            (vec![], Why::Unreachable),
            (vec![status(401)], Why::Refused),
            (vec![status(403)], Why::Forbidden),
            (vec![status(429)], Why::Unreachable),
            (vec![Ok((503, r#"{"error":"account_disabled"}"#.into()))], Why::Off),
            (vec![policy("x", "user")], Why::Answer),
            (vec![Ok((304, String::new())), config("[Interface]", "h3")], Why::Answer),
            (vec![Ok((304, String::new())), Ok((200, r#"{"ok":true,"updated":true}"#.into()))], Why::Answer),
            (vec![Ok((304, String::new())), status(401)], Why::Refused),
        ] {
            t.says(replies);
            assert_eq!(t.a.look(), Err(why));
            assert_eq!(t.on_disk(), before, "{why:?}");
        }
        // eine neue Richtlinie gilt, auch wenn die Konfiguration daneben nicht zu gebrauchen ist
        t.says([policy("user", "always_on"), config("x", "h3")]);
        assert_eq!(t.a.look(), Err(Why::Answer));
        assert_eq!(t.on_disk().policy, Some(Policy { always_on: true, boot: true, kill_switch: false, no_targets: false }));
        assert_eq!(t.on_disk().config, before.config);
    }

    #[test]
    fn what_cannot_be_kept_does_not_count() {
        let mut t = T::ready();
        std::fs::remove_dir_all(&t.f.dir).unwrap();
        let before = t.a.kept().clone();
        assert_eq!(t.a.renew(&key('b')), Err(Why::Store));
        assert_eq!((t.a.kept(), t.asked().len()), (&before, 0), "ohne Speichern wird er auch nicht ausprobiert");
    }

    #[test]
    fn what_goes_into_an_address_or_a_header() {
        for s in ["a&b=1", "a b", "a\r\nX: 1", "", "ä", "a#b", "a%20"] {
            assert_eq!(short(Some(s.into())), None, "{s:?}");
        }
        assert_eq!(short(Some("sha256:0a".into())).as_deref(), Some("sha256:0a"));
    }
}
