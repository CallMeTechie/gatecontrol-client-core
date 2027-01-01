//! Die Aufträge der App: eine Zeile JSON, höchstens MAX Bytes. Es gibt nur diese vier, ohne Pfade, Adressen oder Befehle.

use serde_json::Value;

pub const MAX: usize = 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Order {
    Status,
    Connect,
    Disconnect,
    KillSwitch(bool),
    /// Nur im Versuch: eine Verbindung des Dienstes selbst zu der Adresse in seinem Ordner.
    Reach,
}

impl Order {
    pub fn changes(self) -> bool {
        !matches!(self, Order::Status | Order::Reach)
    }
}

/// `line` ohne den Zeilenumbruch.
pub fn parse(line: &[u8]) -> Result<Order, &'static str> {
    if line.len() > MAX {
        return Err("too_long");
    }
    let Ok(Value::Object(map)) = serde_json::from_slice::<Value>(line) else {
        return Err("invalid");
    };
    let fields = map.len();
    match (map.get("order").and_then(Value::as_str), map.get("on")) {
        (Some("status"), None) if fields == 1 => Ok(Order::Status),
        (Some("reach"), None) if fields == 1 => Ok(Order::Reach),
        (Some("connect"), None) if fields == 1 => Ok(Order::Connect),
        (Some("disconnect"), None) if fields == 1 => Ok(Order::Disconnect),
        (Some("killswitch"), Some(Value::Bool(on))) if fields == 2 => Ok(Order::KillSwitch(*on)),
        _ => Err("invalid"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_orders() {
        assert_eq!(parse(br#"{"order":"status"}"#), Ok(Order::Status));
        assert_eq!(parse(br#"{"order":"connect"}"#), Ok(Order::Connect));
        assert_eq!(parse(br#"{"order":"disconnect"}"#), Ok(Order::Disconnect));
        assert_eq!(parse(br#"{"order":"killswitch","on":true}"#), Ok(Order::KillSwitch(true)));
        assert_eq!(parse(br#"{"on":false,"order":"killswitch"}"#), Ok(Order::KillSwitch(false)));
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
            r#"{"order":"status","on":true}"#,
            r#"{"order":"connect","config":"C:\\x.conf"}"#,
            r#"{"order":"connect","server":"192.0.2.1"}"#,
            r#"{"order":"killswitch"}"#,
            r#"{"order":"killswitch","on":1}"#,
            r#"{"order":"killswitch","on":"true"}"#,
            r#"{"order":"killswitch","on":true,"allow":"0.0.0.0/0"}"#,
            r#"{"order":"run"}"#,
            r#"{"order":"status"}{"order":"connect"}"#,
        ] {
            assert_eq!(parse(bad.as_bytes()), Err("invalid"), "{bad}");
        }
        assert_eq!(parse(b"{\"order\":\"\xff\"}"), Err("invalid"));
        assert_eq!(parse("[".repeat(MAX).as_bytes()), Err("invalid"));
        assert_eq!(parse(&vec![b' '; MAX + 1]), Err("too_long"));
    }
}
