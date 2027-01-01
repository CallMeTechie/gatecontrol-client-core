//! Was die Aufträge tun, und der gemerkte Zustand: Nach einem Absturz stellt der Dienst ihn wieder her.

use super::tunnel::{Dll, Tunnel, LOG};
use super::{block, data, home, Failed};
use crate::conf::{self, Conf};
use crate::orders::Order;
use serde_json::{json, Value};

/// Die Adresse des Servers im Ordner des Dienstes („192.0.2.1:443“).
fn server() -> Option<(std::net::Ipv4Addr, u16)> {
    let a: std::net::SocketAddrV4 = std::fs::read_to_string(data().join("server")).ok()?.trim().parse().ok()?;
    Some((*a.ip(), a.port()))
}

/// Kommt dieses Programm zum Server?
pub fn reach() -> Result<(), Failed> {
    let (ip, port) = server().ok_or(Failed("server", 2))?;
    connect(std::net::SocketAddrV4::new(ip, port))
}

/// Ein Datagramm dorthin. Ob es ankommt, weiß nur die andere Seite.
pub fn datagram(to: std::net::SocketAddrV4) -> std::io::Result<()> {
    let s = std::net::UdpSocket::bind("0.0.0.0:0")?;
    s.connect(to)?;
    s.send(&[b'x'; 64]).map(|_| ())
}

pub fn connect(to: std::net::SocketAddrV4) -> Result<(), Failed> {
    match std::net::TcpStream::connect_timeout(&to.into(), std::time::Duration::from_secs(4)) {
        Ok(_) => Ok(()),
        Err(e) => Err(Failed("reach", e.raw_os_error().unwrap_or(1) as u32)),
    }
}

pub struct Control {
    dll: Result<Dll, Failed>,
    tunnel: Option<Tunnel>,
    want: bool,
    block: bool,
    last: Option<Failed>,
}

impl Control {
    pub fn start() -> Control {
        let state: Value = std::fs::read(data().join("state.json")).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
        let flag = |k: &str| state.get(k).and_then(Value::as_bool).unwrap_or(false);
        let mut c = Control { dll: Dll::load(&home().join("wireguard.dll")), tunnel: None, want: flag("connect"), block: flag("killswitch"), last: None };
        let again = if c.want { c.connect() } else { c.filters() };
        c.last = again.err();
        c
    }

    fn save(&self) -> Result<(), Failed> {
        let step = |e: std::io::Error| Failed("save", e.raw_os_error().unwrap_or(1) as u32);
        let (file, new) = (data().join("state.json"), data().join("state.new"));
        std::fs::write(&new, json!({ "connect": self.want, "killswitch": self.block }).to_string()).map_err(step)?;
        std::fs::rename(new, file).map_err(step)
    }

    fn conf() -> Result<Conf, Failed> {
        let text = std::fs::read_to_string(data().join("tunnel.conf")).map_err(|e| Failed("read_config", e.raw_os_error().unwrap_or(1) as u32))?;
        conf::parse(&text).map_err(|_| Failed("bad_config", 13))
    }

    fn filters(&self) -> Result<(), Failed> {
        if !self.block {
            return Ok(());
        }
        let trial =
            std::fs::read_to_string(data().join("trial")).ok().and_then(|t| Some((*t.as_bytes().first()?, std::path::PathBuf::from(t.get(1..)?.trim()))));
        block::on(
            self.tunnel.as_ref().map(|t| t.luid),
            Self::conf().ok().map(|c| (c.endpoint.0.into(), c.endpoint.1)),
            server().map(|(ip, port)| (ip.into(), port)),
            trial,
        )
    }

    fn connect(&mut self) -> Result<(), Failed> {
        if self.tunnel.is_none() {
            self.tunnel = Some(Tunnel::up(self.dll.clone()?, &Self::conf()?)?);
        }
        self.filters()
    }

    fn run(&mut self, order: Order) -> Result<(), Failed> {
        match order {
            Order::Status => Ok(()),
            Order::Reach => reach(),
            Order::Connect => {
                self.connect()?;
                self.want = true;
                self.save()
            }
            Order::Disconnect => {
                self.want = false;
                self.tunnel = None;
                self.filters().and(self.save())
            }
            // erst merken, dann sperren: Ein Absturz dazwischen lässt nie Filter zurück, von denen der Dienst nichts weiß
            Order::KillSwitch(true) => {
                self.block = true;
                self.save()?;
                self.filters()
            }
            Order::KillSwitch(false) => {
                block::off()?;
                self.block = false;
                self.save()
            }
        }
    }

    pub fn answer(&mut self, order: Order) -> Value {
        if order == Order::Reach {
            return json!({ "ok": true, "reach": reach().err().map_or(0, |f| f.1) });
        }
        if order.changes() {
            if let Ok(mut l) = LOG.lock() {
                l.clear();
            }
            self.last = self.run(order).err();
        }
        let stats = self.tunnel.as_ref().and_then(Tunnel::stats);
        json!({
            "ok": self.last.is_none(),
            "step": self.last.as_ref().map(|f| f.0),
            "code": self.last.as_ref().map(|f| f.1),
            "tunnel": self.tunnel.is_some(),
            "handshake": stats.is_some_and(|s| s.0),
            "tx": stats.map(|s| s.1),
            "rx": stats.map(|s| s.2),
            "killswitch": self.block,
            "privileges": super::privileges(),
            "log": LOG.lock().map(|l| l.clone()).unwrap_or_default(),
        })
    }
}
