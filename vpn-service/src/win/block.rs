//! Kill-Switch über die Windows-Filterplattform: eine eigene Ebene mit festen Kennungen. Einstellungen und Regeln der
//! Windows-Firewall bleiben, wie sie sind; zum Aufheben genügt es, die eigenen Filter zu löschen.
//! Die Filter gelten weiter, wenn der Dienst endet oder abstürzt, und auch nach einem Neustart.

use super::{check, failed, wide, Failed, SERVICE};
use crate::nets;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use windows::core::{GUID, PCWSTR, PWSTR};
use windows::Win32::Foundation::{LocalFree, FWP_E_ALREADY_EXISTS, FWP_E_FILTER_NOT_FOUND, FWP_E_PROVIDER_NOT_FOUND, FWP_E_SUBLAYER_NOT_FOUND, HANDLE, HLOCAL};
use windows::Win32::NetworkManagement::IpHelper::{FreeMibTable, GetUnicastIpAddressTable, MIB_UNICASTIPADDRESS_TABLE};
use windows::Win32::NetworkManagement::WindowsFilteringPlatform::*;
use windows::Win32::Networking::WinSock::{AF_INET, AF_INET6, AF_UNSPEC};
use windows::Win32::Security::Authorization::*;
use windows::Win32::Security::{LookupAccountNameW, PSECURITY_DESCRIPTOR, PSID, SID_NAME_USE};

const PROVIDER: GUID = GUID::from_u128(0x6b0f5a0e_2f0c_4c61_9a55_3f6f0f0d7e20);
const LAYER: GUID = GUID::from_u128(0x6b0f5a0e_2f0c_4c61_9a55_3f6f0f0d7e21);
const FILTER: u128 = 0x6b0f5a0e_2f0c_4c61_9a55_3f6f0f0d7e40;
const FILTERS: u128 = 24;
const AUTHN_WINNT: u32 = 10;
const UDP: u8 = 17;
const TCP: u8 = 6;
const ICMP6: u8 = 58;
/// Das Heimnetz bleibt erreichbar, wie bei der App: dieselben Netze wie in src/system/killswitch.js.
const HOME: [(u32, u32); 3] = [(0x0a00_0000, 0xff00_0000), (0xac10_0000, 0xfff0_0000), (0xc0a8_0000, 0xffff_0000)];
/// Nachbarsuche von IPv6 (Router und Geräte, Frage und Antwort); ohne sie kommt kein Paket zum Router. Windows vergleicht
/// die Art einer ICMP-Nachricht im Feld des eigenen Ports.
const NEIGHBOURS: [u16; 4] = [133, 134, 135, 136];

/// Wer senden darf: ein Programm (wie Windows es nennt; der Kern heißt „System“) und, wenn genannt, nur als dieser Dienst.
struct Who {
    app: *mut FWP_BYTE_BLOB,
    user: Option<FWP_BYTE_BLOB>,
    sd: PSECURITY_DESCRIPTOR,
    any_app: bool,
}

impl Who {
    /// Der Treiber des Tunnels. Der Versuch vergleicht, woran man ihn erkennt: 'a' Programm, 'u' Konto, 'b' beides, 's' der Dienst
    /// (ihm gehört der Socket, den der Treiber benutzt), sonst nichts.
    fn kernel(how: u8) -> Result<Who, Failed> {
        if how == b's' {
            return Who::service();
        }
        let system = Some("S-1-5-18".to_string());
        let mut w = Who::new("System", if matches!(how, b'u' | b'b') { system } else { None })?;
        w.any_app = !matches!(how, b'a' | b'b');
        Ok(w)
    }

    fn service() -> Result<Who, Failed> {
        let exe = std::env::current_exe().map_err(|_| Failed("exe", 2))?;
        Who::new(exe, Some(service_sid()?))
    }

    fn new(app: impl AsRef<std::ffi::OsStr>, sid: Option<String>) -> Result<Who, Failed> {
        let mut w = Who { app: std::ptr::null_mut(), user: None, sd: PSECURITY_DESCRIPTOR::default(), any_app: false };
        let app = wide(app);
        check("filter_app", unsafe { FwpmGetAppIdFromFileName0(PCWSTR(app.as_ptr()), &mut w.app) })?;
        if let Some(sid) = sid {
            let text = wide(format!("O:SYG:SYD:(A;;CC;;;{sid})"));
            let mut size = 0;
            unsafe { ConvertStringSecurityDescriptorToSecurityDescriptorW(PCWSTR(text.as_ptr()), SDDL_REVISION_1, &mut w.sd, Some(&mut size)) }
                .map_err(failed("filter_user"))?;
            w.user = Some(FWP_BYTE_BLOB { size, data: w.sd.0.cast() });
        }
        Ok(w)
    }

    fn conditions(&mut self) -> Vec<FWPM_FILTER_CONDITION0> {
        let mut c = Vec::new();
        if !self.any_app {
            c.push(cond(FWPM_CONDITION_ALE_APP_ID, FWP_BYTE_BLOB_TYPE, FWP_CONDITION_VALUE0_0 { byteBlob: self.app }, FWP_MATCH_EQUAL));
        }
        if let Some(u) = &mut self.user {
            c.push(cond(FWPM_CONDITION_ALE_USER_ID, FWP_SECURITY_DESCRIPTOR_TYPE, FWP_CONDITION_VALUE0_0 { sd: u }, FWP_MATCH_EQUAL));
        }
        c
    }
}

impl Drop for Who {
    fn drop(&mut self) {
        unsafe {
            FwpmFreeMemory0(&mut self.app as *mut _ as *mut *mut core::ffi::c_void);
            if !self.sd.0.is_null() {
                LocalFree(Some(HLOCAL(self.sd.0)));
            }
        }
    }
}

/// Die Kennung, die Windows dem Dienst gibt (S-1-5-80-…), nicht dem Konto, unter dem er läuft.
pub fn service_sid() -> Result<String, Failed> {
    let name = wide(format!("NT SERVICE\\{SERVICE}"));
    let (mut sid, mut domain) = ([0u64; 16], [0u16; 64]);
    let (mut n, mut d, mut kind) = (128, 64, SID_NAME_USE::default());
    let sid = PSID(sid.as_mut_ptr().cast());
    unsafe { LookupAccountNameW(None, PCWSTR(name.as_ptr()), Some(sid), &mut n, Some(PWSTR(domain.as_mut_ptr())), &mut d, &mut kind) }
        .map_err(failed("service_sid"))?;
    let mut text = PWSTR::null();
    unsafe { ConvertSidToStringSidW(sid, &mut text) }.map_err(failed("service_sid"))?;
    let s = unsafe { text.to_string() }.map_err(|_| Failed("service_sid", 13));
    unsafe { LocalFree(Some(HLOCAL(text.0.cast()))) };
    s
}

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

/// Die Netze der Adapter, ohne den Tunnel.
fn own_nets(tunnel: Option<u64>) -> Result<Vec<(IpAddr, u8)>, Failed> {
    let mut table: *mut MIB_UNICASTIPADDRESS_TABLE = std::ptr::null_mut();
    check("own_nets", unsafe { GetUnicastIpAddressTable(AF_UNSPEC, &mut table) }.0)?;
    let rows = unsafe { std::slice::from_raw_parts((*table).Table.as_ptr(), (*table).NumEntries as usize) };
    let mut nets: Vec<_> = rows
        .iter()
        .filter(|r| Some(unsafe { r.InterfaceLuid.Value }) != tunnel)
        .filter_map(|r| {
            let ip: IpAddr = unsafe {
                match r.Address.si_family {
                    AF_INET => Ipv4Addr::from(u32::from_be(r.Address.Ipv4.sin_addr.S_un.S_addr)).into(),
                    AF_INET6 => Ipv6Addr::from(r.Address.Ipv6.sin6_addr.u.Byte).into(),
                    _ => return None,
                }
            };
            nets::own(ip, r.OnLinkPrefixLength)
        })
        .collect();
    unsafe { FreeMibTable(table.cast()) };
    nets.sort();
    nets.dedup();
    Ok(nets)
}

fn cond(field: GUID, kind: FWP_DATA_TYPE, value: FWP_CONDITION_VALUE0_0, how: FWP_MATCH_TYPE) -> FWPM_FILTER_CONDITION0 {
    FWPM_FILTER_CONDITION0 { fieldKey: field, matchType: how, conditionValue: FWP_CONDITION_VALUE0 { r#type: kind, Anonymous: value } }
}

/// Erlaubt bleiben: der PC selbst, der Tunnel, das Heimnetz, das eigene Netz (nets.rs), die Adresse vom Router (DHCP), die Nachbarsuche von IPv6; die
/// Gegenstelle des Tunnels und der Server nur für diesen Dienst.
/// `trial`: Im Versuch liegt die Gegenstelle auf demselben Rechner. Verbindungen dieses PCs zu sich selbst sind dann nicht
/// allgemein erlaubt, sonst käme jedes Programm zu ihr; genannt sind das Merkmal für den Treiber und das Programm der Gegenstelle.
pub fn on(tunnel: Option<u64>, endpoint: Option<(IpAddr, u16)>, server: Option<(IpAddr, u16)>, trial: Option<(u8, std::path::PathBuf)>) -> Result<(), Failed> {
    let (mut kernel, mut service) = (Who::kernel(trial.as_ref().map_or(b's', |t| t.0))?, Who::service()?);
    let mut peer = trial.as_ref().filter(|t| t.1.is_absolute()).map(|t| Who::new(&t.1, None)).transpose()?;
    let own = own_nets(tunnel)?;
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
            let connects = layer == FWPM_LAYER_ALE_AUTH_CONNECT_V4 || layer == FWPM_LAYER_ALE_AUTH_CONNECT_V6;
            if let (Some(p), true) = (&mut peer, connects) {
                add(layer, true, &mut p.conditions())?;
            }
            if trial.is_none() || !connects {
                add(layer, true, &mut [cond(FWPM_CONDITION_FLAGS, FWP_UINT32, loopback, FWP_MATCH_FLAGS_ALL_SET)])?;
            }
            if let Some(mut luid) = tunnel {
                add(layer, true, &mut [cond(FWPM_CONDITION_IP_LOCAL_INTERFACE, FWP_UINT64, FWP_CONDITION_VALUE0_0 { uint64: &mut luid }, FWP_MATCH_EQUAL)])?;
            }
            let equal = |field, kind, value| cond(field, kind, value, FWP_MATCH_EQUAL);
            let protocol = |p| equal(FWPM_CONDITION_IP_PROTOCOL, FWP_UINT8, FWP_CONDITION_VALUE0_0 { uint8: p });
            let port = |field, p| equal(field, FWP_UINT16, FWP_CONDITION_VALUE0_0 { uint16: p });
            // muss liegen bleiben, bis der Filter angelegt ist: die Bedingung zeigt darauf
            let mut v6 = FWP_BYTE_ARRAY16::default();
            for (to, transport, who, here) in [(endpoint, UDP, &mut kernel, true), (server, TCP, &mut service, connects)] {
                let Some((ip, p)) = to.filter(|t| here && t.0.is_ipv4() == v4) else { continue };
                let value = match ip {
                    IpAddr::V4(a) => (FWP_UINT32, FWP_CONDITION_VALUE0_0 { uint32: a.into() }),
                    IpAddr::V6(a) => {
                        v6.byteArray16 = a.octets();
                        (FWP_BYTE_ARRAY16_TYPE, FWP_CONDITION_VALUE0_0 { byteArray16: &mut v6 })
                    }
                };
                let mut c = vec![protocol(transport), equal(FWPM_CONDITION_IP_REMOTE_ADDRESS, value.0, value.1), port(FWPM_CONDITION_IP_REMOTE_PORT, p)];
                c.extend(who.conditions());
                add(layer, true, &mut c)?;
            }
            // mehrere Werte zum selben Merkmal: einer davon genügt
            let mut own4: Vec<_> = own
                .iter()
                .filter_map(|(ip, p)| match ip {
                    IpAddr::V4(a) if v4 => Some(FWP_V4_ADDR_AND_MASK { addr: (*a).into(), mask: u32::MAX << (32 - *p as u32) }),
                    _ => None,
                })
                .collect();
            let mut own6: Vec<_> = own
                .iter()
                .filter_map(|(ip, p)| match ip {
                    IpAddr::V6(a) if !v4 => Some(FWP_V6_ADDR_AND_MASK { addr: a.octets(), prefixLength: *p }),
                    _ => None,
                })
                .collect();
            let mut c: Vec<_> = own4
                .iter_mut()
                .map(|n| equal(FWPM_CONDITION_IP_REMOTE_ADDRESS, FWP_V4_ADDR_MASK, FWP_CONDITION_VALUE0_0 { v4AddrMask: n }))
                .chain(own6.iter_mut().map(|n| equal(FWPM_CONDITION_IP_REMOTE_ADDRESS, FWP_V6_ADDR_MASK, FWP_CONDITION_VALUE0_0 { v6AddrMask: n })))
                .collect();
            // ohne Bedingung wäre alles erlaubt
            if !c.is_empty() {
                add(layer, true, &mut c)?;
            }
            if v4 {
                let mut nets = HOME.map(|(addr, mask)| FWP_V4_ADDR_AND_MASK { addr, mask });
                let mut home: Vec<_> =
                    nets.iter_mut().map(|n| equal(FWPM_CONDITION_IP_REMOTE_ADDRESS, FWP_V4_ADDR_MASK, FWP_CONDITION_VALUE0_0 { v4AddrMask: n })).collect();
                add(layer, true, &mut home)?;
                add(layer, true, &mut [protocol(UDP), port(FWPM_CONDITION_IP_LOCAL_PORT, 68), port(FWPM_CONDITION_IP_REMOTE_PORT, 67)])?;
            } else {
                let mut c = vec![protocol(ICMP6)];
                c.extend(NEIGHBOURS.map(|t| port(FWPM_CONDITION_IP_LOCAL_PORT, t)));
                add(layer, true, &mut c)?;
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
