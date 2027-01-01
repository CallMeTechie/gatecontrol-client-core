//! Die Internetsperre über die Windows-Filterplattform: eine eigene Ebene mit festen Kennungen. Einstellungen und Regeln der
//! Windows-Firewall bleiben, wie sie sind; zum Aufheben genügt es, die eigenen Filter zu löschen.
//! Die Filter gelten weiter, wenn der Dienst endet oder abstürzt, und auch nach einem Neustart.

use super::{failed, wide, Failed, SERVICE};
use crate::block::{self, Block, Is};
use crate::conf::Net;
use crate::nets;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use windows::core::{GUID, HRESULT, PCWSTR, PWSTR};
use windows::Win32::Foundation::*;
use windows::Win32::NetworkManagement::IpHelper::{FreeMibTable, GetUnicastIpAddressTable, MIB_UNICASTIPADDRESS_TABLE};
use windows::Win32::NetworkManagement::WindowsFilteringPlatform::*;
use windows::Win32::Networking::WinSock::{AF_INET, AF_INET6, AF_UNSPEC};
use windows::Win32::Security::Authorization::*;
use windows::Win32::Security::{CheckTokenMembership, LookupAccountNameW, PSECURITY_DESCRIPTOR, PSID, SID_NAME_USE};

const PROVIDER: GUID = GUID::from_u128(0x6b0f5a0e_2f0c_4c61_9a55_3f6f0f0d7e20);
const LAYER: GUID = GUID::from_u128(0x6b0f5a0e_2f0c_4c61_9a55_3f6f0f0d7e21);
const FILTER: u128 = 0x6b0f5a0e_2f0c_4c61_9a55_3f6f0f0d8000;
/// So viele Kennungen gehören uns. Beim Aufheben werden alle gelöscht, auch von einer anderen Fassung.
const FILTERS: u128 = 256;
const AUTHN_WINNT: u32 = 10;

fn check(step: &'static str, code: u32) -> Result<(), Failed> {
    if code == 0 {
        Ok(())
    } else {
        Err(Failed(step, code))
    }
}

fn unless(step: &'static str, code: u32, fine: HRESULT) -> Result<(), Failed> {
    if code == fine.0 as u32 {
        Ok(())
    } else {
        check(step, code)
    }
}

/// Dieser Dienst: sein Programm, wie Windows es nennt, und seine Dienstkennung
struct Who {
    app: *mut FWP_BYTE_BLOB,
    user: FWP_BYTE_BLOB,
    sd: PSECURITY_DESCRIPTOR,
}

impl Who {
    fn service() -> Result<Who, Failed> {
        let exe = std::env::current_exe().map_err(|_| Failed("exe", 2))?;
        let sid = service_sid()?;
        let mut w = Who { app: std::ptr::null_mut(), user: FWP_BYTE_BLOB::default(), sd: PSECURITY_DESCRIPTOR::default() };
        let app = wide(exe);
        check("filter_app", unsafe { FwpmGetAppIdFromFileName0(PCWSTR(app.as_ptr()), &mut w.app) })?;
        let text = wide(format!("O:SYG:SYD:(A;;CC;;;{sid})"));
        unsafe { ConvertStringSecurityDescriptorToSecurityDescriptorW(PCWSTR(text.as_ptr()), SDDL_REVISION_1, &mut w.sd, Some(&mut w.user.size)) }
            .map_err(failed("filter_user"))?;
        w.user.data = w.sd.0.cast();
        Ok(w)
    }
}

impl Drop for Who {
    fn drop(&mut self) {
        unsafe {
            if !self.app.is_null() {
                FwpmFreeMemory0((&raw mut self.app).cast());
            }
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
            unless("filter_delete", unsafe { FwpmFilterDeleteByKey0(self.0, &GUID::from_u128(FILTER + i)) }, FWP_E_FILTER_NOT_FOUND)?;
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
pub fn own_nets(tunnel: Option<u64>) -> Result<Vec<Net>, Failed> {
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

/// Was ein Filter vergleicht, liegt hier, bis er angelegt ist: Die Bedingungen zeigen darauf.
#[derive(Default)]
struct Values {
    luid: Box<u64>,
    v4: Vec<FWP_V4_ADDR_AND_MASK>,
    v6: Vec<FWP_V6_ADDR_AND_MASK>,
    conditions: Vec<FWPM_FILTER_CONDITION0>,
}

impl Values {
    /// Mehrere Werte zum selben Merkmal heißen für Windows: einer davon genügt
    fn of(all: &[Is], who: &mut Who) -> Values {
        let mut v = Values::default();
        for is in all {
            match is {
                Is::Interface(i) => *v.luid = *i,
                Is::Remote(nets) => {
                    for (a, size) in nets {
                        match a {
                            IpAddr::V4(a) => {
                                let mask = u32::MAX.checked_shl(32 - u32::from(*size)).unwrap_or(0);
                                v.v4.push(FWP_V4_ADDR_AND_MASK { addr: (*a).into(), mask });
                            }
                            IpAddr::V6(a) => v.v6.push(FWP_V6_ADDR_AND_MASK { addr: a.octets(), prefixLength: *size }),
                        }
                    }
                }
                _ => {}
            }
        }
        let mut add = |field: GUID, kind: FWP_DATA_TYPE, value: FWP_CONDITION_VALUE0_0| {
            let how = if kind == FWP_UINT32 { FWP_MATCH_FLAGS_ALL_SET } else { FWP_MATCH_EQUAL };
            v.conditions.push(FWPM_FILTER_CONDITION0 {
                fieldKey: field,
                matchType: how,
                conditionValue: FWP_CONDITION_VALUE0 { r#type: kind, Anonymous: value },
            });
        };
        for is in all {
            match is {
                Is::Loopback => add(FWPM_CONDITION_FLAGS, FWP_UINT32, FWP_CONDITION_VALUE0_0 { uint32: FWP_CONDITION_FLAG_IS_LOOPBACK }),
                Is::Interface(_) => add(FWPM_CONDITION_IP_LOCAL_INTERFACE, FWP_UINT64, FWP_CONDITION_VALUE0_0 { uint64: &mut *v.luid }),
                Is::Protocol(p) => add(FWPM_CONDITION_IP_PROTOCOL, FWP_UINT8, FWP_CONDITION_VALUE0_0 { uint8: *p }),
                Is::LocalPorts(l) => l.iter().for_each(|p| add(FWPM_CONDITION_IP_LOCAL_PORT, FWP_UINT16, FWP_CONDITION_VALUE0_0 { uint16: *p })),
                Is::RemotePort(p) => add(FWPM_CONDITION_IP_REMOTE_PORT, FWP_UINT16, FWP_CONDITION_VALUE0_0 { uint16: *p }),
                Is::Remote(_) => {
                    for n in &mut v.v4 {
                        add(FWPM_CONDITION_IP_REMOTE_ADDRESS, FWP_V4_ADDR_MASK, FWP_CONDITION_VALUE0_0 { v4AddrMask: n });
                    }
                    for n in &mut v.v6 {
                        add(FWPM_CONDITION_IP_REMOTE_ADDRESS, FWP_V6_ADDR_MASK, FWP_CONDITION_VALUE0_0 { v6AddrMask: n });
                    }
                }
                Is::Service => {
                    add(FWPM_CONDITION_ALE_APP_ID, FWP_BYTE_BLOB_TYPE, FWP_CONDITION_VALUE0_0 { byteBlob: who.app });
                    add(FWPM_CONDITION_ALE_USER_ID, FWP_SECURITY_DESCRIPTOR_TYPE, FWP_CONDITION_VALUE0_0 { sd: &mut who.user });
                }
            }
        }
        v
    }
}

/// Trägt dieser Prozess die Dienstkennung? Ohne sie schlösse die Sperre auch den Dienst selbst aus (`sidtype unrestricted`, der Installer).
fn is_service() -> Result<(), Failed> {
    let text = wide(service_sid()?);
    let mut sid = PSID::default();
    unsafe { ConvertStringSidToSidW(PCWSTR(text.as_ptr()), &mut sid) }.map_err(failed("service_sid"))?;
    let mut member = windows::core::BOOL::default();
    let r = unsafe { CheckTokenMembership(None, sid, &mut member) }.map_err(failed("service_token"));
    unsafe { LocalFree(Some(HLOCAL(sid.0))) };
    r?;
    if member.as_bool() {
        Ok(())
    } else {
        Err(Failed("service_token", 1))
    }
}

/// Setzt die Sperre, oder ersetzt sie ohne Lücke. Dieselbe gilt auch in der Startphase von Windows, dort nur mit dem Nötigsten.
pub fn on(b: &Block) -> Result<(), Failed> {
    is_service()?;
    let mut who = Who::service()?;
    let e = Engine::open()?;
    let mut name = wide("GateControl VPN");
    let show = FWPM_DISPLAY_DATA0 { name: PWSTR(name.as_mut_ptr()), description: PWSTR::null() };
    let mut provider = PROVIDER;
    // Gibt es den Dienst nicht mehr, oder soll er nicht von selbst starten, setzt Windows die Filter beim Hochfahren nicht wieder ein
    let mut owner = wide(SERVICE);
    e.transaction(|| {
        let p = FWPM_PROVIDER0 {
            providerKey: PROVIDER,
            displayData: show,
            flags: FWPM_PROVIDER_FLAG_PERSISTENT,
            serviceName: PWSTR(owner.as_mut_ptr()),
            ..Default::default()
        };
        unless("filter_provider", unsafe { FwpmProviderAdd0(e.0, &p, None) }, FWP_E_ALREADY_EXISTS)?;
        let l = FWPM_SUBLAYER0 {
            subLayerKey: LAYER,
            displayData: show,
            flags: FWPM_SUBLAYER_FLAG_PERSISTENT,
            providerKey: &mut provider,
            weight: 0xffff,
            ..Default::default()
        };
        unless("filter_layer", unsafe { FwpmSubLayerAdd0(e.0, &l, None) }, FWP_E_ALREADY_EXISTS)?;
        e.clear()?;
        let mut next = 0;
        let mut add = |layer: GUID, boot: bool, permit: Option<&[Is]>| {
            if next == FILTERS {
                return Err(Failed("filter_count", 0));
            }
            let mut v = permit.map(|all| Values::of(all, &mut who)).unwrap_or_default();
            if permit.is_some() && v.conditions.is_empty() {
                return Err(Failed("filter_empty", 0)); // ließe alles durch
            }
            let f = FWPM_FILTER0 {
                filterKey: GUID::from_u128(FILTER + next),
                displayData: show,
                flags: if boot { FWPM_FILTER_FLAG_BOOTTIME } else { FWPM_FILTER_FLAG_PERSISTENT },
                providerKey: &mut provider,
                layerKey: layer,
                subLayerKey: LAYER,
                weight: FWP_VALUE0 { r#type: FWP_UINT8, Anonymous: FWP_VALUE0_0 { uint8: if permit.is_some() { 15 } else { 0 } } },
                numFilterConditions: v.conditions.len() as u32,
                filterCondition: if v.conditions.is_empty() { std::ptr::null_mut() } else { v.conditions.as_mut_ptr() },
                action: FWPM_ACTION0 { r#type: if permit.is_some() { FWP_ACTION_PERMIT } else { FWP_ACTION_BLOCK }, ..Default::default() },
                ..Default::default()
            };
            next += 1;
            check("filter_add", unsafe { FwpmFilterAdd0(e.0, &f, None, None) })
        };
        for (layer, v6, out) in [
            (FWPM_LAYER_ALE_AUTH_CONNECT_V4, false, true),
            (FWPM_LAYER_ALE_AUTH_CONNECT_V6, true, true),
            (FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, false, false),
            (FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, true, false),
        ] {
            for (boot, permits) in [(false, block::allowed(b, v6, out)), (true, block::basics(v6))] {
                for p in &permits {
                    add(layer, boot, Some(p))?;
                }
                add(layer, boot, None)?;
            }
        }
        Ok(())
    })
}

/// Hebt die Sperre auf. Braucht weder den Dienst noch etwas von dem, was er sich merkt.
pub fn off() -> Result<(), Failed> {
    let e = Engine::open()?;
    e.transaction(|| {
        e.clear()?;
        unless("filter_layer", unsafe { FwpmSubLayerDeleteByKey0(e.0, &LAYER) }, FWP_E_SUBLAYER_NOT_FOUND)?;
        unless("filter_provider", unsafe { FwpmProviderDeleteByKey0(e.0, &PROVIDER) }, FWP_E_PROVIDER_NOT_FOUND)
    })
}

/// Steht sie? Gefragt wird Windows, nicht das Gedächtnis des Dienstes. Die Ebene gibt es nur zusammen mit ihren Filtern.
pub fn is_on() -> Result<bool, Failed> {
    let e = Engine::open()?;
    let mut l: *mut FWPM_SUBLAYER0 = std::ptr::null_mut();
    let code = unsafe { FwpmSubLayerGetByKey0(e.0, &LAYER, &mut l) };
    if code == FWP_E_SUBLAYER_NOT_FOUND.0 as u32 {
        return Ok(false);
    }
    check("filter_state", code)?;
    unsafe { FwpmFreeMemory0((&raw mut l).cast()) };
    Ok(true)
}
