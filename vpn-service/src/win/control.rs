//! Was die Aufträge tun, und der gemerkte Zustand: Nach einem Absturz stellt der Dienst ihn wieder her.

use super::tunnel::{Dll, Tunnel, LOG};
use super::{block, data, home, Failed};
use crate::conf::{self, Conf};
use crate::orders::Order;
use serde_json::{json, Value};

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
        block::on(self.tunnel.as_ref().map(|t| t.luid), Self::conf().ok().map(|c| c.endpoint))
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
