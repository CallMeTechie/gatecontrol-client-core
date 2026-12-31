//! Kill-Switch über die Windows-Filterplattform: eine eigene Ebene mit festen Kennungen. Einstellungen und Regeln der
//! Windows-Firewall bleiben, wie sie sind; zum Aufheben genügt es, die eigenen Filter zu löschen.
//! Die Filter gelten weiter, wenn der Dienst endet oder abstürzt, und auch nach einem Neustart.

use super::{check, Failed};
use std::net::Ipv4Addr;
use windows::core::{GUID, PWSTR};
use windows::Win32::Foundation::{FWP_E_ALREADY_EXISTS, FWP_E_FILTER_NOT_FOUND, FWP_E_PROVIDER_NOT_FOUND, FWP_E_SUBLAYER_NOT_FOUND, HANDLE};
use windows::Win32::NetworkManagement::WindowsFilteringPlatform::*;

const PROVIDER: GUID = GUID::from_u128(0x6b0f5a0e_2f0c_4c61_9a55_3f6f0f0d7e20);
const LAYER: GUID = GUID::from_u128(0x6b0f5a0e_2f0c_4c61_9a55_3f6f0f0d7e21);
const FILTER: u128 = 0x6b0f5a0e_2f0c_4c61_9a55_3f6f0f0d7e40;
const FILTERS: u128 = 24;
const AUTHN_WINNT: u32 = 10;
const UDP: u8 = 17;

struct Engine(HANDLE);

impl Engine {
    fn open() -> Result<Engine, Failed> {
        let mut h = HANDLE::default();
        check("filter_open", unsafe { FwpmEngineOpen0(None, AUTHN_WINNT, None, None, &mut h) })?;
        Ok(Engine(h))
    }

    /// Alles oder nichts: Zwischen den alten und den neuen Filtern gibt es keine Lücke.
    fn transaction(&self, f: impl FnOnce() -> Result<(), Failed>) -> Result<(), Failed> {
        check("filter_begin", unsafe { FwpmTransactionBegin0(self.0, 0) })?;
        match f() {
            Ok(()) => check("filter_commit", unsafe { FwpmTransactionCommit0(self.0) }),
            Err(e) => {
                unsafe { FwpmTransactionAbort0(self.0) };
                Err(e)
            }
        }
    }

    fn clear(&self) -> Result<(), Failed> {
        for i in 0..FILTERS {
            let code = unsafe { FwpmFilterDeleteByKey0(self.0, &GUID::from_u128(FILTER + i)) };
            if code != FWP_E_FILTER_NOT_FOUND.0 as u32 {
                check("filter_delete", code)?;
            }
        }
        Ok(())
    }
}

impl Drop for Engine {
    fn drop(&mut self) {
        unsafe { FwpmEngineClose0(self.0) };
    }
}

fn cond(field: GUID, kind: FWP_DATA_TYPE, value: FWP_CONDITION_VALUE0_0, how: FWP_MATCH_TYPE) -> FWPM_FILTER_CONDITION0 {
    FWPM_FILTER_CONDITION0 { fieldKey: field, matchType: how, conditionValue: FWP_CONDITION_VALUE0 { r#type: kind, Anonymous: value } }
}

/// Erlaubt bleiben: der PC selbst, der Tunnel, die Gegenstelle des Tunnels, die Adresse vom Router (DHCP).
pub fn on(tunnel: Option<u64>, endpoint: Option<(Ipv4Addr, u16)>) -> Result<(), Failed> {
    let e = Engine::open()?;
    let mut name: Vec<u16> = super::wide("GateControl VPN (Versuch)");
    let show = FWPM_DISPLAY_DATA0 { name: PWSTR(name.as_mut_ptr()), description: PWSTR::null() };
    let mut key = PROVIDER;
    e.transaction(|| {
        let there = |step, code: u32| if code == FWP_E_ALREADY_EXISTS.0 as u32 { Ok(()) } else { check(step, code) };
        let p = FWPM_PROVIDER0 { providerKey: PROVIDER, displayData: show, flags: FWPM_PROVIDER_FLAG_PERSISTENT, ..Default::default() };
        there("filter_provider", unsafe { FwpmProviderAdd0(e.0, &p, None) })?;
        let l = FWPM_SUBLAYER0 {
            subLayerKey: LAYER,
            displayData: show,
            flags: FWPM_SUBLAYER_FLAG_PERSISTENT,
            providerKey: &mut key,
            weight: 0xffff,
            ..Default::default()
        };
        there("filter_layer", unsafe { FwpmSubLayerAdd0(e.0, &l, None) })?;
        e.clear()?;
        let mut next = 0;
        let mut add = |layer: GUID, permit: bool, conds: &mut [FWPM_FILTER_CONDITION0]| {
            assert!(next < FILTERS);
            let f = FWPM_FILTER0 {
                filterKey: GUID::from_u128(FILTER + next),
                displayData: show,
                flags: FWPM_FILTER_FLAG_PERSISTENT,
                providerKey: &mut key,
                layerKey: layer,
                subLayerKey: LAYER,
                weight: FWP_VALUE0 { r#type: FWP_UINT8, Anonymous: FWP_VALUE0_0 { uint8: if permit { 15 } else { 0 } } },
                numFilterConditions: conds.len() as u32,
                filterCondition: if conds.is_empty() { std::ptr::null_mut() } else { conds.as_mut_ptr() },
                action: FWPM_ACTION0 { r#type: if permit { FWP_ACTION_PERMIT } else { FWP_ACTION_BLOCK }, ..Default::default() },
                ..Default::default()
            };
            next += 1;
            check("filter_add", unsafe { FwpmFilterAdd0(e.0, &f, None, None) })
        };
        for (layer, v4) in [
            (FWPM_LAYER_ALE_AUTH_CONNECT_V4, true),
            (FWPM_LAYER_ALE_AUTH_CONNECT_V6, false),
            (FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, true),
            (FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, false),
        ] {
            let loopback = FWP_CONDITION_VALUE0_0 { uint32: FWP_CONDITION_FLAG_IS_LOOPBACK };
            add(layer, true, &mut [cond(FWPM_CONDITION_FLAGS, FWP_UINT32, loopback, FWP_MATCH_FLAGS_ALL_SET)])?;
            if let Some(mut luid) = tunnel {
                add(layer, true, &mut [cond(FWPM_CONDITION_IP_LOCAL_INTERFACE, FWP_UINT64, FWP_CONDITION_VALUE0_0 { uint64: &mut luid }, FWP_MATCH_EQUAL)])?;
            }
            if v4 {
                let udp = || cond(FWPM_CONDITION_IP_PROTOCOL, FWP_UINT8, FWP_CONDITION_VALUE0_0 { uint8: UDP }, FWP_MATCH_EQUAL);
                let port = |field, p| cond(field, FWP_UINT16, FWP_CONDITION_VALUE0_0 { uint16: p }, FWP_MATCH_EQUAL);
                if let Some((ip, p)) = endpoint {
                    let ip = cond(FWPM_CONDITION_IP_REMOTE_ADDRESS, FWP_UINT32, FWP_CONDITION_VALUE0_0 { uint32: ip.into() }, FWP_MATCH_EQUAL);
                    add(layer, true, &mut [udp(), ip, port(FWPM_CONDITION_IP_REMOTE_PORT, p)])?;
                }
                add(layer, true, &mut [udp(), port(FWPM_CONDITION_IP_LOCAL_PORT, 68), port(FWPM_CONDITION_IP_REMOTE_PORT, 67)])?;
            }
            add(layer, false, &mut [])?;
        }
        Ok(())
    })
}

/// Auch der Notausgang (`--unblock`): braucht weder Dienst noch Bestand.
pub fn off() -> Result<(), Failed> {
    let e = Engine::open()?;
    e.transaction(|| {
        e.clear()?;
        let gone = |step, code: u32, missing: windows::core::HRESULT| if code == missing.0 as u32 { Ok(()) } else { check(step, code) };
        gone("filter_layer", unsafe { FwpmSubLayerDeleteByKey0(e.0, &LAYER) }, FWP_E_SUBLAYER_NOT_FOUND)?;
        gone("filter_provider", unsafe { FwpmProviderDeleteByKey0(e.0, &PROVIDER) }, FWP_E_PROVIDER_NOT_FOUND)
    })
}
