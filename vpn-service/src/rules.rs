//! Wer darf was. Jeder Auftrag gilt als der eines fremden Programms der angemeldeten Person.

use crate::protocol::Order;

/// Wer fragt: aus dem Token am anderen Ende der Pipe, nie aus der Nachricht.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Caller {
    pub account: String,
    /// Administratoren, mit allen Rechten
    pub admin: bool,
    /// Die Sitzung wird gerade benutzt, am Bildschirm oder über Remotedesktop
    pub active: bool,
    /// Nur ein Hinweis, kein Beweis
    pub program: String,
}

/// Was für diesen PC gilt.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Rules {
    /// Richtlinie: immer an
    pub always_on: bool,
    /// Richtlinie: Kill-Switch vorgeschrieben. Trennen darf man, die Sperre bleibt dann.
    pub kill_switch: bool,
    /// „Ausschalten nur mit Administratorrechten“
    pub admin_only: bool,
}

pub fn may(order: Order, caller: &Caller, rules: Rules) -> Result<(), &'static str> {
    if !order.switches() {
        return Ok(());
    }
    if !caller.active {
        return Err("session");
    }
    let prescribed = match order {
        Order::Disconnect => rules.always_on,
        Order::KillSwitch(false) => rules.kill_switch,
        _ => return Ok(()),
    };
    if prescribed {
        return Err("policy");
    }
    if rules.admin_only && !caller.admin {
        return Err("admin_needed");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use Order::*;

    #[test]
    fn who_may_switch() {
        let who = |admin, active| Caller { account: "a".into(), admin, active, program: String::new() };
        let (person, admin) = (who(false, true), who(true, true));
        let none = Rules::default();
        let all = [Status, Connect, Disconnect, KillSwitch(true), KillSwitch(false)];
        for o in all {
            assert_eq!(may(o, &person, none), Ok(()));
            for a in [false, true] {
                assert_eq!(may(o, &who(a, false), none), if o == Status { Ok(()) } else { Err("session") });
            }
        }
        // die Richtlinie gilt auch für Administratoren
        for c in [&person, &admin] {
            let on = Rules { always_on: true, ..none };
            assert_eq!(all.map(|o| may(o, c, on)), [Ok(()), Ok(()), Err("policy"), Ok(()), Ok(())]);
            let block = Rules { kill_switch: true, ..none };
            assert_eq!(all.map(|o| may(o, c, block)), [Ok(()), Ok(()), Ok(()), Ok(()), Err("policy")]);
        }
        let only = Rules { admin_only: true, ..none };
        assert_eq!(all.map(|o| may(o, &person, only)), [Ok(()), Ok(()), Err("admin_needed"), Ok(()), Err("admin_needed")]);
        assert!(all.iter().all(|o| may(*o, &admin, only).is_ok()));
    }
}
