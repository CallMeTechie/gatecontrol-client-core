//! Das Format: je Zeile ein JSON-Objekt, höchstens MAX Bytes. Was nicht genau passt, wird ohne Wirkung abgelehnt: unbekannte,
//! fehlende und doppelte Felder ebenso wie andere Werte. Kein Auftrag enthält Pfade oder Befehle; die Adresse des Servers nur
//! `setup`, und das nur von einem Administrator.

use crate::store::Secret;
use serde::de::{self, Deserialize, Deserializer, MapAccess, Visitor};
use std::fmt;

pub const MAX: usize = 16 * 1024;
pub const VERSION: u64 = 1;
/// Die älteste Fassung, die der Dienst noch versteht: immer die vorige
pub const OLDEST: u64 = 1;
const FIELDS: usize = 4;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Order {
    Status,
    Connect,
    Disconnect,
    KillSwitch(bool),
    /// Einen Zugang einrichten
    SetUp {
        server: String,
        key: Secret,
    },
    /// Ein neuer Schlüssel für dasselbe Gerät
    Renew {
        key: Secret,
    },
    /// Jetzt nachsehen, ob sich am Server etwas geändert hat
    Look,
    /// Was für den ganzen PC gilt. None: bleibt, wie es ist.
    Set(Settings),
    /// Die App soll das VPN wieder selbst führen
    HandBack,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Settings {
    pub boot: Option<bool>,
    pub admin_only: Option<bool>,
    /// Was durch den Tunnel geht, je Zeile ein Netz, eine Adresse oder ein Name; leer: alles
    pub targets: Option<String>,
}

impl Order {
    /// Schaltet das VPN oder die Sperre, oder gibt beides ab
    pub fn switches(&self) -> bool {
        matches!(self, Order::Connect | Order::Disconnect | Order::KillSwitch(_) | Order::HandBack)
    }
    pub fn name(&self) -> &'static str {
        match self {
            Order::Status => "status",
            Order::Connect => "connect",
            Order::Disconnect => "disconnect",
            Order::KillSwitch(true) => "killswitch_on",
            Order::KillSwitch(false) => "killswitch_off",
            Order::SetUp { .. } => "setup",
            Order::Renew { .. } => "renew",
            Order::Look => "look",
            Order::Set(_) => "set",
            Order::HandBack => "hand_back",
        }
    }
}

#[derive(Debug, PartialEq)]
enum Scalar {
    Text(String),
    Number(u64),
    Bool(bool),
}

/// Ein Objekt aus wenigen einfachen Werten, jeder Name einmal. serde_json allein nähme bei doppelten still den letzten.
struct Flat(Vec<(String, Scalar)>);

impl<'de> Deserialize<'de> for Scalar {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl Visitor<'_> for V {
            type Value = Scalar;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("ein einfacher Wert")
            }
            fn visit_bool<E: de::Error>(self, v: bool) -> Result<Scalar, E> {
                Ok(Scalar::Bool(v))
            }
            fn visit_u64<E: de::Error>(self, v: u64) -> Result<Scalar, E> {
                Ok(Scalar::Number(v))
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<Scalar, E> {
                Ok(Scalar::Text(v.to_string()))
            }
        }
        d.deserialize_any(V)
    }
}

impl<'de> Deserialize<'de> for Flat {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = Flat;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("ein Objekt")
            }
            fn visit_map<A: MapAccess<'de>>(self, mut m: A) -> Result<Flat, A::Error> {
                let mut out: Vec<(String, Scalar)> = Vec::new();
                while let Some(k) = m.next_key::<String>()? {
                    if out.len() == FIELDS || out.iter().any(|(o, _)| *o == k) {
                        return Err(de::Error::custom("Feld"));
                    }
                    out.push((k, m.next_value()?));
                }
                Ok(Flat(out))
            }
        }
        d.deserialize_map(V)
    }
}

fn read(line: &[u8]) -> Result<Flat, &'static str> {
    if line.len() > MAX {
        return Err("too_long");
    }
    serde_json::from_slice(line).map_err(|_| "invalid")
}

/// Die erste Nachricht jeder Verbindung: `{"hello":1}` → die Fassung, die beide verstehen.
pub fn hello(line: &[u8]) -> Result<u64, &'static str> {
    match read(line)?.0.as_slice() {
        [(k, Scalar::Number(v))] if k == "hello" => (OLDEST..=VERSION).contains(v).then_some(*v).ok_or("version"),
        _ => Err("invalid"),
    }
}

/// Jede weitere Nachricht.
pub fn order(line: &[u8]) -> Result<Order, &'static str> {
    let Flat(mut fields) = read(line)?;
    fields.sort_by(|a, b| a.0.cmp(&b.0));
    match fields.as_slice() {
        [(k, Scalar::Text(name))] if k == "order" => match name.as_str() {
            "status" => Ok(Order::Status),
            "connect" => Ok(Order::Connect),
            "disconnect" => Ok(Order::Disconnect),
            "look" => Ok(Order::Look),
            "hand_back" => Ok(Order::HandBack),
            _ => Err("invalid"),
        },
        [(o, Scalar::Bool(on)), (k, Scalar::Text(name))] if k == "order" && name == "killswitch" && o == "on" => Ok(Order::KillSwitch(*on)),
        [(k, Scalar::Text(key)), (o, Scalar::Text(name))] if k == "key" && o == "order" && name == "renew" => Ok(Order::Renew { key: Secret(key.clone()) }),
        [(k, Scalar::Text(key)), (o, Scalar::Text(name)), (s, Scalar::Text(server))] if k == "key" && o == "order" && s == "server" && name == "setup" => {
            Ok(Order::SetUp { server: server.clone(), key: Secret(key.clone()) })
        }
        all => settings(all).map(Order::Set).ok_or("invalid"),
    }
}

/// `{"order":"set"}` und mindestens ein Schalter
fn settings(fields: &[(String, Scalar)]) -> Option<Settings> {
    let (mut s, mut named) = (Settings::default(), false);
    for (k, v) in fields {
        match (k.as_str(), v) {
            ("order", Scalar::Text(t)) if t == "set" => named = true,
            ("boot", Scalar::Bool(b)) => s.boot = Some(*b),
            ("admin_only", Scalar::Bool(b)) => s.admin_only = Some(*b),
            ("targets", Scalar::Text(t)) => s.targets = Some(t.clone()),
            _ => return None,
        }
    }
    (named && s != Settings::default()).then_some(s)
}

/// Zeilen aus dem, was in Stücken ankommt.
#[derive(Default)]
pub struct Lines(Vec<u8>);

impl Lines {
    pub fn push(&mut self, part: &[u8]) {
        self.0.extend_from_slice(part);
    }
    /// None: noch keine ganze Zeile
    pub fn next_line(&mut self) -> Option<Result<Vec<u8>, &'static str>> {
        match self.0.iter().position(|b| *b == b'\n') {
            Some(n) if n > MAX => Some(Err("too_long")),
            Some(n) => {
                let mut line: Vec<u8> = self.0.drain(..=n).collect();
                line.pop();
                Some(Ok(line))
            }
            None if self.0.len() > MAX => Some(Err("too_long")),
            None => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_orders() {
        for (line, want) in [
            (r#"{"order":"status"}"#, Order::Status),
            (r#" { "order" : "connect" } "#, Order::Connect),
            (r#"{"order":"disconnect"}"#, Order::Disconnect),
            (r#"{"order":"killswitch","on":true}"#, Order::KillSwitch(true)),
            (r#"{"on":false,"order":"killswitch"}"#, Order::KillSwitch(false)),
            (r#"{"order":"look"}"#, Order::Look),
            (r#"{"order":"hand_back"}"#, Order::HandBack),
            (r#"{"order":"set","boot":false}"#, Order::Set(Settings { boot: Some(false), ..Settings::default() })),
            (r#"{"admin_only":true,"order":"set","boot":true}"#, Order::Set(Settings { boot: Some(true), admin_only: Some(true), targets: None })),
            (
                r#"{"order":"set","targets":"10.1.0.0/16\nx.example.com"}"#,
                Order::Set(Settings { targets: Some("10.1.0.0/16\nx.example.com".into()), ..Settings::default() }),
            ),
            (r#"{"order":"renew","key":"k"}"#, Order::Renew { key: Secret("k".into()) }),
            (r#"{"order":"setup","server":"s","key":"k"}"#, Order::SetUp { server: "s".into(), key: Secret("k".into()) }),
        ] {
            assert_eq!(order(line.as_bytes()), Ok(want), "{line}");
        }
    }

    #[test]
    fn everything_else_is_refused() {
        for bad in [
            "",
            "{}",
            "[]",
            "null",
            "\"status\"",
            r#"{"order":"Status"}"#,
            r#"{"order":["status"]}"#,
            r#"{"order":{"order":"status"}}"#,
            r#"{"order":null}"#,
            r#"{"order":"status","on":true}"#,
            r#"{"order":"set"}"#,
            r#"{"order":"set","boot":1}"#,
            r#"{"order":"set","targets":true}"#,
            r#"{"order":"set","boot":true,"kill_switch":true}"#,
            r#"{"boot":true}"#,
            r#"{"order":"connect","config":"x"}"#,
            r#"{"order":"connect","order":"connect"}"#,
            r#"{"order":"connect","order":"disconnect"}"#,
            r#"{"order":"connect","\u006frder":"disconnect"}"#,
            r#"{"order":"killswitch"}"#,
            r#"{"order":"killswitch","on":1}"#,
            r#"{"order":"killswitch","on":"true"}"#,
            r#"{"order":"killswitch","on":true,"on":false}"#,
            r#"{"order":"killswitch","on":true,"allow":"x"}"#,
            r#"{"order":"setup"}"#,
            r#"{"order":"setup","key":"k"}"#,
            r#"{"order":"setup","server":"s"}"#,
            r#"{"order":"setup","server":"s","key":1}"#,
            r#"{"order":"setup","server":"s","key":"k","config":"x"}"#,
            r#"{"order":"renew"}"#,
            r#"{"order":"renew","key":"k","server":"s"}"#,
            r#"{"order":"renew","server":"s"}"#,
            r#"{"order":"look","key":"k"}"#,
            r#"{"hello":1}"#,
            r#"{"order":"status"}{"order":"connect"}"#,
            r#"{"order":"status""#,
        ] {
            assert_eq!(order(bad.as_bytes()), Err("invalid"), "{bad}");
        }
        assert_eq!(order(b"{\"order\":\"\xff\"}"), Err("invalid"));
        assert_eq!(order("[".repeat(MAX).as_bytes()), Err("invalid"));
        assert_eq!(order(&vec![b' '; MAX + 1]), Err("too_long"));
    }

    #[test]
    fn the_first_message_is_the_version() {
        assert_eq!(hello(br#"{"hello":1}"#), Ok(1));
        for other in [0, VERSION + 1, u64::MAX] {
            assert_eq!(hello(format!(r#"{{"hello":{other}}}"#).as_bytes()), Err("version"));
        }
        for bad in [r#"{"order":"status"}"#, r#"{"hello":"1"}"#, r#"{"hello":1.0}"#, r#"{"hello":-1}"#, r#"{"hello":1,"hello":1}"#, r#"{"hello":1,"x":1}"#] {
            assert_eq!(hello(bad.as_bytes()), Err("invalid"), "{bad}");
        }
    }

    #[test]
    fn lines_from_parts() {
        let mut l = Lines::default();
        l.push(b"ab");
        assert_eq!(l.next_line(), None);
        l.push(b"c\n\nde\nf");
        assert_eq!(l.next_line(), Some(Ok(b"abc".to_vec())));
        assert_eq!(l.next_line(), Some(Ok(vec![])));
        assert_eq!(l.next_line(), Some(Ok(b"de".to_vec())));
        assert_eq!(l.next_line(), None);
        let mut l = Lines::default();
        l.push(&vec![b'x'; MAX]);
        assert_eq!(l.next_line(), None);
        l.push(b"x");
        assert_eq!(l.next_line(), Some(Err("too_long")));
    }

    /// Zufällige und verdrehte Eingaben: nie ein Absturz, und angenommen wird nur, was genau ein Auftrag ist.
    #[test]
    fn random_input() {
        let mut x = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = move |n: usize| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x % n as u64) as usize
        };
        let parts = [
            "{",
            "}",
            "\"",
            ":",
            ",",
            "order",
            "on",
            "true",
            "false",
            "status",
            "connect",
            "killswitch",
            "hello",
            "1",
            "look",
            "setup",
            "renew",
            "key",
            "server",
            "\\u0000",
            "[",
            " ",
            "\u{fc}",
        ];
        let good = [r#"{"order":"status"}"#, r#"{"order":"killswitch","on":true}"#, r#"{"hello":1}"#];
        for i in 0..200_000 {
            let mut line: Vec<u8> = match i % 3 {
                0 => (0..next(40)).map(|_| next(256) as u8).collect(),
                1 => (0..next(14)).flat_map(|_| parts[next(parts.len())].bytes()).collect(),
                _ => good[next(good.len())].bytes().collect(),
            };
            if i % 3 == 2 {
                let at = next(line.len());
                line[at] = next(256) as u8;
            }
            let _ = hello(&line);
            if let Ok(o) = order(&line) {
                let v: serde_json::Value = serde_json::from_slice(&line).unwrap();
                let fields = match o {
                    Order::SetUp { .. } => 3,
                    Order::KillSwitch(_) | Order::Renew { .. } => 2,
                    _ => 1,
                };
                assert_eq!(v.as_object().unwrap().len(), fields);
            }
        }
    }
}
