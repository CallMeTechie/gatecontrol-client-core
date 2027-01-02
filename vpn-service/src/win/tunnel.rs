//! Der Tunnel unter Windows: wireguard.dll neben der exe; Adressen, Namensserver und Routen über iphlpapi, ohne andere Programme.

use super::{block, failed, folder, log, wide, Failed};
use crate::block::Block;
use crate::conf::{self, Conf, Host};
use crate::dns;
use crate::route::{self, Ledger, Row, Want};
use crate::store::{Leads, Store};
use crate::tunnel::Net;
use crate::wire::{self, Traffic};
use std::cell::Cell;
use std::ffi::c_void;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, ToSocketAddrs};
use std::os::windows::ffi::OsStringExt;
use std::os::windows::fs::OpenOptionsExt;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};
use windows::core::{s, w, GUID, PCSTR, PCWSTR, PWSTR};
use windows::Win32::Foundation::*;
use windows::Win32::NetworkManagement::IpHelper::*;
use windows::Win32::NetworkManagement::Ndis::{IF_OPER_STATUS, NET_LUID_LH};
use windows::Win32::Networking::WinSock::*;
use windows::Win32::System::LibraryLoader::*;
use windows::Win32::System::Registry::*;
use windows::Win32::System::SystemInformation::GetSystemDirectoryW;

const NAME: &str = "gatecontrol0";
const KIND: &str = "GateControl";
/// Immer derselbe, damit Windows nicht jedes Mal ein neues Netz sieht
const ADAPTER: GUID = GUID::from_u128(0x6b0f5a0e_2f0c_4c61_9a55_3f6f0f0d7e11);

type Create = unsafe extern "system" fn(PCWSTR, PCWSTR, *const GUID) -> *mut c_void;
type Close = unsafe extern "system" fn(*mut c_void);
type Luid = unsafe extern "system" fn(*mut c_void, *mut NET_LUID_LH);
type SetState = unsafe extern "system" fn(*mut c_void, i32) -> i32;
type SetConf = unsafe extern "system" fn(*mut c_void, *const c_void, u32) -> i32;
type GetConf = unsafe extern "system" fn(*mut c_void, *mut c_void, *mut u32) -> i32;

/// wireguard.dll. Ihre Meldungen gehen nirgends hin: Sie nennen Adressen.
#[derive(Clone, Copy)]
struct Dll {
    create: Create,
    close: Close,
    luid: Luid,
    set_state: SetState,
    set_conf: SetConf,
    get_conf: GetConf,
}

impl Dll {
    /// Nur die neben der exe, und was sie braucht, nur aus System32: In beide Ordner schreibt nur ein Administrator.
    #[allow(clippy::missing_transmute_annotations)] // das Ziel steht da, die Quelle ist immer FARPROC
    fn load() -> Result<Dll, Failed> {
        let file = std::env::current_exe().ok().and_then(|e| Some(e.parent()?.join("wireguard.dll"))).ok_or(Failed("dll", 2))?;
        let name = wide(file);
        let m =
            unsafe { LoadLibraryExW(PCWSTR(name.as_ptr()), None, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32) }.map_err(failed("dll"))?;
        let f = |name: PCSTR| unsafe { GetProcAddress(m, name) }.ok_or(Failed("dll", 127));
        // SAFETY: Namen und Formen aus wireguard.h
        unsafe {
            Ok(Dll {
                create: std::mem::transmute::<_, Create>(f(s!("WireGuardCreateAdapter"))?),
                close: std::mem::transmute::<_, Close>(f(s!("WireGuardCloseAdapter"))?),
                luid: std::mem::transmute::<_, Luid>(f(s!("WireGuardGetAdapterLUID"))?),
                set_state: std::mem::transmute::<_, SetState>(f(s!("WireGuardSetAdapterState"))?),
                set_conf: std::mem::transmute::<_, SetConf>(f(s!("WireGuardSetConfiguration"))?),
                get_conf: std::mem::transmute::<_, GetConf>(f(s!("WireGuardGetConfiguration"))?),
            })
        }
    }
}

fn last(step: &'static str) -> Failed {
    Failed(step, unsafe { GetLastError() }.0)
}

fn check(step: &'static str, r: WIN32_ERROR) -> Result<(), Failed> {
    if r == NO_ERROR {
        Ok(())
    } else {
        Err(Failed(step, r.0))
    }
}

fn sockaddr(a: IpAddr) -> SOCKADDR_INET {
    SocketAddr::new(a, 0).into()
}

pub fn address(a: &SOCKADDR_INET) -> Option<IpAddr> {
    // SAFETY: Die Familie sagt, welche Form gilt
    unsafe {
        match a.si_family {
            AF_INET => Some(IpAddr::V4(Ipv4Addr::from(u32::from_be(a.Ipv4.sin_addr.S_un.S_addr)))),
            AF_INET6 => Some(IpAddr::V6(a.Ipv6.sin6_addr.u.Byte.into())),
            _ => None,
        }
    }
}

fn route(luid: NET_LUID_LH, to: IpAddr, size: u8, via: SOCKADDR_INET) -> MIB_IPFORWARD_ROW2 {
    let mut r = MIB_IPFORWARD_ROW2::default();
    unsafe { InitializeIpForwardEntry(&mut r) };
    r.InterfaceLuid = luid;
    r.DestinationPrefix = IP_ADDRESS_PREFIX { Prefix: sockaddr(conf::masked(to, size)), PrefixLength: size };
    r.NextHop = via;
    r.Metric = 0;
    r
}

/// Alle Routen einer Familie
fn routes(family: ADDRESS_FAMILY) -> Vec<MIB_IPFORWARD_ROW2> {
    let mut t = std::ptr::null_mut();
    unsafe {
        if GetIpForwardTable2(family, &mut t) != NO_ERROR || t.is_null() {
            return Vec::new();
        }
        let all = std::slice::from_raw_parts((*t).Table.as_ptr(), (*t).NumEntries as usize).to_vec();
        FreeMibTable(t.cast());
        all
    }
}

fn metric(luid: NET_LUID_LH, family: ADDRESS_FAMILY) -> Option<u32> {
    let mut i = MIB_IPINTERFACE_ROW { Family: family, InterfaceLuid: luid, ..Default::default() };
    (unsafe { GetIpInterfaceEntry(&mut i) } == NO_ERROR && i.Connected).then_some(i.Metric)
}

fn row(r: &MIB_IPFORWARD_ROW2) -> Option<Row> {
    Some(Row {
        to: (address(&r.DestinationPrefix.Prefix)?, r.DestinationPrefix.PrefixLength),
        via: address(&r.NextHop)?,
        interface: unsafe { r.InterfaceLuid.Value },
        metric: metric(r.InterfaceLuid, r.DestinationPrefix.Prefix.family()).map(|m| m.saturating_add(r.Metric)),
        set: r.Protocol == MIB_IPPROTO_NETMGMT,
    })
}

trait Family {
    fn family(&self) -> ADDRESS_FAMILY;
}
impl Family for SOCKADDR_INET {
    fn family(&self) -> ADDRESS_FAMILY {
        unsafe { self.si_family }
    }
}

/// Löscht die Route, die der Dienst gesetzt hat, und nur sie.
fn host(a: IpAddr) -> conf::Net {
    (a, if a.is_ipv4() { 32 } else { 128 })
}

fn forget(ledger: &Ledger) {
    let Some(mine) = ledger.mine() else { return };
    for r in routes(if mine.to.is_ipv4() { AF_INET } else { AF_INET6 }).iter().filter(|r| row(r).is_some_and(|r| r.is(&mine))) {
        let _ = unsafe { DeleteIpForwardEntry2(r) };
    }
    ledger.is(None);
}

struct Up {
    dll: Dll,
    adapter: *mut c_void,
    luid: NET_LUID_LH,
    /// Was durch den Tunnel geht
    routes: Vec<conf::Net>,
    /// Dazu diese Namen
    names: Vec<String>,
    /// Nur ausgewählte Ziele
    chosen: bool,
    /// Hat das VPN IPv4, hat es IPv6?
    families: [bool; 2],
    /// Der Server, wenn er einen Namen hat
    server: Option<String>,
    /// Die Gegenstelle: Sie geht nie durch den Tunnel
    to: Cell<IpAddr>,
    ledger: Arc<Ledger>,
}

// SAFETY: Der Adapter gehört nur diesem Wert, benutzt wird er unter der Sperre von `Wg`.
unsafe impl Send for Up {}

impl Up {
    fn new(dll: Dll, ledger: Arc<Ledger>, c: &Conf, to: SocketAddr) -> Result<Up, Failed> {
        let (name, kind) = (wide(NAME), wide(KIND));
        let adapter = unsafe { (dll.create)(PCWSTR(name.as_ptr()), PCWSTR(kind.as_ptr()), &ADAPTER) };
        if adapter.is_null() {
            return Err(last("adapter"));
        }
        let mut luid = NET_LUID_LH::default();
        unsafe { (dll.luid)(adapter, &mut luid) };
        // ab hier räumt Drop auf, auch wenn ein Schritt scheitert
        let families = [false, true].map(|v6| c.addresses.iter().any(|(a, _)| a.is_ipv6() == v6));
        let server = if let Host::Name(n) = &c.endpoint.0 { Some(n.clone()) } else { None };
        let up = Up { dll, adapter, luid, routes: c.routes(), names: c.names(), chosen: c.targets.is_some(), families, server, to: Cell::new(to.ip()), ledger };
        up.configure(c, to)?;
        for v6 in [false, true] {
            if !families[usize::from(v6)] {
                if up.chosen {
                    up.there(v6, 10);
                }
                continue;
            }
            match up.network(c, v6) {
                Ok(()) => {}
                // IPv6 kann in Windows ausgeschaltet sein
                Err(f) if v6 && c.addresses.iter().any(|(a, _)| a.is_ipv4()) => log::warn("Der Tunnel geht nur mit IPv4", f),
                Err(f) => return Err(f),
            }
        }
        up.names(c)?;
        up.tend(to.ip());
        for n in up.routes.iter().filter(|n| **n != host(to.ip())) {
            match up.through(*n) {
                NO_ERROR | ERROR_OBJECT_ALREADY_EXISTS => {}
                e if n.0.is_ipv6() || !families[0] => log::warn("Eine Route in den Tunnel fehlt", Failed("route", e.0)),
                e => return Err(Failed("route", e.0)),
            }
        }
        if unsafe { (dll.set_state)(adapter, 1) } == 0 {
            return Err(last("state"));
        }
        flush();
        Ok(up)
    }

    /// Eine Route in den Tunnel. Hat das VPN diese Art von Adressen nicht, endet ein ausgewähltes Ziel dort: WireGuard weist die Pakete
    /// ab, und es geht nicht still daran vorbei. Geht ohnehin alles durch den Tunnel, bleibt die andere Art, wie sie ist.
    fn through(&self, (a, size): conf::Net) -> WIN32_ERROR {
        if !self.chosen && !self.families[usize::from(a.is_ipv6())] {
            return NO_ERROR;
        }
        let any = if a.is_ipv4() { Ipv4Addr::UNSPECIFIED.into() } else { std::net::Ipv6Addr::UNSPECIFIED.into() };
        unsafe { CreateIpForwardEntry2(&route(self.luid, a, size, sockaddr(any))) }
    }

    fn configure(&self, c: &Conf, to: SocketAddr) -> Result<(), Failed> {
        let words = wire::encode(c, to);
        if unsafe { (self.dll.set_conf)(self.adapter, words.as_ptr().cast(), (words.len() * 8) as u32) } == 0 {
            return Err(last("config"));
        }
        self.to.set(to.ip());
        Ok(())
    }

    /// Wartet, bis Windows den neuen Adapter für diese Art von Adressen kennt
    fn there(&self, v6: bool, tries: u32) {
        let mut i = MIB_IPINTERFACE_ROW { Family: if v6 { AF_INET6 } else { AF_INET }, InterfaceLuid: self.luid, ..Default::default() };
        for _ in 0..tries {
            if unsafe { GetIpInterfaceEntry(&mut i) } != ERROR_NOT_FOUND {
                return;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// Adressen und die Eigenschaften der Schnittstelle
    fn network(&self, c: &Conf, v6: bool) -> Result<(), Failed> {
        let family = if v6 { AF_INET6 } else { AF_INET };
        let mut i = MIB_IPINTERFACE_ROW { Family: family, InterfaceLuid: self.luid, ..Default::default() };
        self.there(v6, 60);
        check("interface", unsafe { GetIpInterfaceEntry(&mut i) })?;
        for (a, size) in c.addresses.iter().filter(|(a, _)| a.is_ipv6() == v6) {
            let mut row = MIB_UNICASTIPADDRESS_ROW::default();
            unsafe { InitializeUnicastIpAddressEntry(&mut row) };
            row.InterfaceLuid = self.luid;
            row.Address = sockaddr(*a);
            row.OnLinkPrefixLength = *size;
            row.DadState = IpDadStatePreferred;
            match unsafe { CreateUnicastIpAddressEntry(&row) } {
                NO_ERROR | ERROR_OBJECT_ALREADY_EXISTS => {}
                e => return Err(Failed("address", e.0)),
            }
        }
        if let Some(m) = c.mtu {
            i.NlMtu = u32::from(m);
        }
        if self.routes.iter().any(|(a, size)| *size == 0 && a.is_ipv6() == v6) {
            (i.UseAutomaticMetric, i.Metric) = (false, 0); // alles durch den Tunnel: Er kommt vor allen anderen
        }
        if v6 {
            i.RouterDiscoveryBehavior = RouterDiscoveryDisabled;
            i.ManagedAddressConfigurationSupported = false;
            i.OtherStatefulConfigurationSupported = false;
        }
        i.DadTransmits = 0;
        i.SitePrefixLength = 0; // sonst lehnt Windows es für IPv4 ab
        check("interface", unsafe { SetIpInterfaceEntry(&mut i) })
    }

    fn names(&self, c: &Conf) -> Result<(), Failed> {
        let mut guid = GUID::default();
        check("dns", unsafe { ConvertInterfaceLuidToGuid(&self.luid, &mut guid) })?;
        let mut servers = c.dns.clone();
        if servers.is_empty() {
            // wie in der App: das erste Gerät im Netz des VPN
            servers.extend(c.addresses.iter().filter(|(a, _)| a.is_ipv4()).take(1).map(|(a, _)| match conf::masked(*a, 24) {
                IpAddr::V4(n) => IpAddr::V4(Ipv4Addr::from(u32::from(n) + 1)),
                a => a,
            }));
        }
        for v6 in [false, true] {
            let all: Vec<String> = servers.iter().filter(|a| a.is_ipv6() == v6).map(ToString::to_string).collect();
            if all.is_empty() {
                continue;
            }
            let mut text = wide(all.join(","));
            let settings = DNS_INTERFACE_SETTINGS {
                Version: DNS_INTERFACE_SETTINGS_VERSION1,
                Flags: u64::from(DNS_SETTING_NAMESERVER | if v6 { DNS_SETTING_IPV6 } else { 0 }),
                NameServer: PWSTR(text.as_mut_ptr()),
                ..Default::default()
            };
            match check("dns", unsafe { SetInterfaceDnsSettings(guid, &settings) }) {
                Err(f) if !v6 => return Err(f),
                _ => {}
            }
        }
        Ok(())
    }

    /// Führt eine Route den Weg zum Server in den Tunnel, bekommt er eine eigene daran vorbei, so wie Windows sonst ginge.
    fn tend(&self, to: IpAddr) {
        let mut all = routes(if to.is_ipv4() { AF_INET } else { AF_INET6 });
        // ein Ziel mit dieser Adresse kann da gewesen sein, bevor es der Server wurde
        all.retain(|r| {
            let inside = row(r).is_some_and(|r| route::leads_in(&r, to, unsafe { self.luid.Value }));
            !(inside && unsafe { DeleteIpForwardEntry2(r) } == NO_ERROR)
        });
        let rows: Vec<Row> = all.iter().filter_map(row).collect();
        let mine = self.ledger.mine();
        let want = match route::want(&rows, to, mine.as_ref(), unsafe { self.luid.Value }, &self.routes) {
            Want::Wait => return,
            Want::None => None,
            Want::Some(b) => Some(b),
        };
        if want == mine && mine.is_none_or(|m| rows.iter().any(|r| r.is(&m))) {
            return;
        }
        forget(&self.ledger);
        if let Some(b) = want {
            self.ledger.is(Some(b));
            let luid = NET_LUID_LH { Value: b.interface };
            // steht dort in diesem Moment schon eine, gehört sie jemand anderem
            if unsafe { CreateIpForwardEntry2(&route(luid, b.to, if b.to.is_ipv4() { 32 } else { 128 }, sockaddr(b.via))) } != NO_ERROR {
                self.ledger.is(None);
            }
        }
    }

    fn traffic(&self) -> Option<Traffic> {
        let mut words = vec![0u64; 1024];
        let mut size = (words.len() * 8) as u32;
        if unsafe { (self.dll.get_conf)(self.adapter, words.as_mut_ptr().cast(), &mut size) } == 0 {
            return None;
        }
        wire::traffic(words.get(..size as usize / 8)?)
    }
}

impl Drop for Up {
    fn drop(&mut self) {
        // mit dem Adapter gehen seine Adressen, Namensserver und Routen
        unsafe { (self.dll.close)(self.adapter) };
        forget(&self.ledger);
        flush();
    }
}

/// Antworten von vorher gelten mit anderen Namensservern nicht mehr (wie `ipconfig /flushdns`)
fn flush() {
    unsafe {
        let Ok(m) = LoadLibraryExW(w!("dnsapi.dll"), None, LOAD_LIBRARY_SEARCH_SYSTEM32) else { return };
        if let Some(f) = GetProcAddress(m, s!("DnsFlushResolverCache")) {
            let f: unsafe extern "system" fn() -> i32 = std::mem::transmute(f);
            f();
        }
    }
}

/// So lange darf die eigene Namensabfrage dauern
const NAMES: Duration = Duration::from_secs(4);
/// So viele Adressen je Name
const MOST: usize = 16;

/// Nach einem Namen fragen, solange die Sperre steht: ohne den Dienst von Windows, aber in derselben Reihenfolge.
pub fn look_up(name: &str) -> Vec<IpAddr> {
    let mut dir = [0u16; 260];
    let n = unsafe { GetSystemDirectoryW(Some(&mut dir)) } as usize;
    let file = dir.get(..n).filter(|d| !d.is_empty()).map(|d| std::path::PathBuf::from(std::ffi::OsString::from_wide(d)).join(r"drivers\etc\hosts"));
    let here = file.and_then(|f| std::fs::read(f).ok()).map(|t| dns::hosts(&String::from_utf8_lossy(&t), name)).unwrap_or_default();
    if here.is_empty() {
        dns::lookup(name, &name_servers(), NAMES)
    } else {
        here
    }
}

/// Die Namensserver aller Adapter, die gerade etwas mit dem Netz zu tun haben, auch der des Tunnels
fn name_servers() -> Vec<SocketAddr> {
    let mut b = vec![0u64; 8 * 1024];
    let mut size = (b.len() * 8) as u32;
    let first = b.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
    let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_FRIENDLY_NAME;
    if unsafe { GetAdaptersAddresses(u32::from(AF_UNSPEC.0), flags, None, Some(first), &mut size) } != 0 {
        return Vec::new();
    }
    let mut all = Vec::new();
    let mut a: *const IP_ADAPTER_ADDRESSES_LH = first;
    // SAFETY: Die Listen liegen in `b`, Windows beendet sie mit null
    while let Some(adapter) = unsafe { a.as_ref() } {
        a = adapter.Next;
        if adapter.OperStatus != IF_OPER_STATUS(1) {
            continue;
        }
        let mut s: *const IP_ADAPTER_DNS_SERVER_ADDRESS_XP = adapter.FirstDnsServerAddress;
        while let Some(server) = unsafe { s.as_ref() } {
            s = server.Next;
            let Some(ip) = (unsafe { server.Address.lpSockaddr.cast::<SOCKADDR_INET>().as_ref() }).and_then(address) else { continue };
            // fec0::/10 trägt Windows selbst ein, wenn es keinen gibt
            let placeholder = matches!(ip, IpAddr::V6(v) if v.segments()[0] & 0xffc0 == 0xfec0);
            let at = SocketAddr::new(ip, 53);
            if !placeholder && !all.contains(&at) {
                all.push(at);
            }
        }
    }
    all
}

/// So lange darf ein Adapter der App nach dem Wechsel noch da sein: Windows räumt ihn erst einen Moment nach ihrem Ende weg
const LINGERS: Duration = Duration::from_secs(10);

/// Ein Tunnel der App: dieselbe Art von Adapter, aber nicht der des Dienstes
fn app_adapter() -> bool {
    let mut b = vec![0u64; 8 * 1024];
    let mut size = (b.len() * 8) as u32;
    let first = b.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
    let flags = GAA_FLAG_SKIP_UNICAST | GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER | GAA_FLAG_INCLUDE_ALL_INTERFACES;
    if unsafe { GetAdaptersAddresses(u32::from(AF_UNSPEC.0), flags, None, Some(first), &mut size) } != 0 {
        return false;
    }
    let ours = format!("{{{ADAPTER:?}}}");
    let mut a: *const IP_ADAPTER_ADDRESSES_LH = first;
    // SAFETY: Die Listen und Texte liegen in `b`, Windows beendet sie mit null
    while let Some(adapter) = unsafe { a.as_ref() } {
        a = adapter.Next;
        let id = unsafe { adapter.AdapterName.to_string() }.unwrap_or_default();
        let kind = unsafe { adapter.Description.to_string() }.unwrap_or_default();
        if kind.starts_with(&format!("{KIND} Tunnel")) && !id.eq_ignore_ascii_case(&ours) {
            return true;
        }
    }
    false
}

/// Nur für die Tests: ein Adapter wie der einer älteren App, bis `until` zurückkehrt
#[cfg(feature = "test-probe")]
pub fn like_the_app(until: impl FnOnce()) -> Result<(), u32> {
    let dll = Dll::load().map_err(|f| f.1)?;
    let (name, kind) = (wide(NAME), wide(KIND));
    let adapter = unsafe { (dll.create)(PCWSTR(name.as_ptr()), PCWSTR(kind.as_ptr()), std::ptr::null()) };
    if adapter.is_null() {
        return Err(last("adapter").1);
    }
    until();
    unsafe { (dll.close)(adapter) };
    Ok(())
}

/// Die Ablage, wenn der Ordner dem Dienst gehört
fn store() -> Option<Store> {
    folder::place().ok().filter(|d| folder::is_ours(d)).map(|d| Store::new(&d))
}

#[derive(Default)]
struct Seat {
    /// Offen heißt: Nur der Dienst schaltet
    file: Option<std::fs::File>,
    /// Seit wann ein Adapter der App im Weg ist
    rival: Option<Instant>,
}

#[derive(Default)]
pub struct Wg {
    seat: Mutex<Seat>,
    dll: Mutex<Option<Dll>>,
    up: Arc<Mutex<Option<Up>>>,
    /// Werden die Namen der Ziele gerade aufgelöst, und was kommt danach?
    naming: Arc<Mutex<(bool, Option<Vec<String>>)>>,
    /// Woran die Sperre zuletzt scheiterte
    block: AtomicU32,
    ledger: Arc<Ledger>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Wg {
    pub fn new(ledger: Arc<Ledger>) -> Wg {
        Wg { ledger, ..Wg::default() }
    }

    fn dll(&self) -> Result<Dll, Failed> {
        let mut d = lock(&self.dll);
        match *d {
            Some(d) => Ok(d),
            None => Dll::load().inspect(|now| *d = Some(*now)),
        }
    }
}

fn said(f: Failed) -> &'static str {
    log::warn("Der Tunnel ließ sich nicht aufbauen", f);
    if matches!(f.0, "dll" | "adapter") {
        "driver"
    } else {
        "windows"
    }
}

/// Ein flüchtiger Schlüssel in der Registry ist nach dem Hochfahren weg. Geht es nicht, gilt es nicht als Hochfahren: Dann bleibt alles,
/// wie es war.
fn first_since_boot() -> bool {
    let (mut key, mut how) = (HKEY::default(), REG_CREATE_KEY_DISPOSITION::default());
    let r = unsafe {
        RegCreateKeyExW(
            HKEY_LOCAL_MACHINE,
            w!(r"SOFTWARE\GateControlVpnService"),
            None,
            None,
            REG_OPTION_VOLATILE,
            KEY_QUERY_VALUE | KEY_WOW64_64KEY,
            None,
            &mut key,
            Some(&mut how),
        )
    };
    if r != ERROR_SUCCESS {
        log::warn("Ob der PC gerade hochfuhr, ist nicht festzustellen", Failed("boot", r.0));
        return false;
    }
    let _ = unsafe { RegCloseKey(key) };
    how == REG_CREATED_NEW_KEY
}

/// Die Adressen hinter den Namen der Ziele kommen in den Tunnel, nie eine, unter der es den Server gibt.
fn through_to(up: &Mutex<Option<Up>>, names: &[String]) {
    // Windows fragt jetzt auch die Namensserver des VPN
    let ask =
        |name: &str| -> Vec<IpAddr> { (name, 0).to_socket_addrs().map(|a| a.map(|a| a.ip()).filter(conf::usable).take(MOST).collect()).unwrap_or_default() };
    let server = lock(up).as_ref().and_then(|u| u.server.clone()).map(|n| ask(&n)).unwrap_or_default();
    for n in names {
        let all = ask(n);
        // inzwischen kann es ein anderer Tunnel sein, oder keiner
        if let Some(u) = lock(up).as_ref().filter(|u| u.names == names) {
            for a in all.into_iter().filter(|a| u.to.get() != *a && !server.contains(a)) {
                let _ = u.through(host(a));
            }
        }
    }
}

impl Net for Wg {
    fn lead(&self) -> Option<Leads> {
        let store = store()?;
        let mut seat = lock(&self.seat);
        match store.lead() {
            Err(_) => return None,
            Ok(Leads::App) => {
                *seat = Seat::default();
                return Some(Leads::App);
            }
            Ok(Leads::Service) => {}
        }
        if !app_adapter() {
            seat.rival = None;
        } else if seat.rival.get_or_insert_with(Instant::now).elapsed() < LINGERS {
            return None;
        }
        // die App hält sie, bis sie fertig ist; auch ein Virenscanner kann sie kurz belegen
        let file = std::fs::OpenOptions::new().read(true).write(true).create(true).truncate(false).share_mode(0).open(store.seat()).ok()?;
        // bis hierher konnte es noch jemand ändern
        if store.lead() != Ok(Leads::Service) {
            return None;
        }
        seat.file = Some(file);
        Some(Leads::Service)
    }
    fn rival(&self) -> bool {
        app_adapter()
    }
    fn hand_back(&self) -> bool {
        if store().is_none_or(|s| s.set_lead(Leads::App).is_err()) {
            return false;
        }
        log::info("Die App führt das VPN jetzt selbst.");
        *lock(&self.seat) = Seat::default();
        true
    }
    fn begin(&self) {
        forget(&self.ledger);
    }
    fn booted(&self) -> bool {
        first_since_boot()
    }
    fn resolve(&self, name: &str, shut: bool) -> Vec<IpAddr> {
        if shut {
            return look_up(name);
        }
        (name, 0u16).to_socket_addrs().map(|all| all.map(|a| a.ip()).collect()).unwrap_or_default()
    }
    fn up(&self, c: &Conf, to: SocketAddr) -> Result<(), &'static str> {
        let up = self.dll().and_then(|d| Up::new(d, self.ledger.clone(), c, to)).map_err(said)?;
        *lock(&self.up) = Some(up);
        Ok(())
    }
    fn turn(&self, c: &Conf, to: SocketAddr) -> Result<(), &'static str> {
        let up = lock(&self.up);
        let Some(up) = up.as_ref() else { return Err("windows") };
        let was = up.to.get();
        up.tend(to.ip());
        up.configure(c, to).map_err(said)?;
        // nicht mehr der Server, aber selbst ein Ziel
        if was != to.ip() && up.routes.contains(&host(was)) {
            let _ = up.through(host(was));
        }
        Ok(())
    }
    fn tend(&self, to: IpAddr) {
        if let Some(up) = lock(&self.up).as_ref() {
            up.tend(to);
        }
    }
    fn traffic(&self) -> Option<Traffic> {
        lock(&self.up).as_ref().and_then(Up::traffic)
    }
    fn down(&self) {
        drop(lock(&self.up).take());
    }
    fn luid(&self) -> Option<u64> {
        lock(&self.up).as_ref().map(|u| unsafe { u.luid.Value })
    }
    fn own(&self) -> Vec<conf::Net> {
        block::own_nets(self.luid()).unwrap_or_default()
    }
    fn names(&self, names: Vec<String>) {
        {
            let mut n = lock(&self.naming);
            if n.0 {
                n.1 = Some(names); // gleich danach
                return;
            }
            n.0 = true;
        }
        let (up, naming) = (self.up.clone(), self.naming.clone());
        let started = std::thread::Builder::new().spawn(move || {
            let mut names = names;
            loop {
                through_to(&up, &names);
                let mut n = lock(&naming);
                match n.1.take() {
                    Some(next) => names = next,
                    None => {
                        n.0 = false;
                        return;
                    }
                }
            }
        });
        if started.is_err() {
            *lock(&self.naming) = (false, None);
        }
    }
    fn blocked(&self) -> Option<bool> {
        block::is_on().ok()
    }
    fn block(&self, b: Option<&Block>) -> Result<(), &'static str> {
        let r = match b {
            Some(b) => block::on(b),
            None => block::off(),
        };
        // einmal je Grund, nicht bei jedem Versuch
        let code = r.err().map_or(0, |f| f.1.max(1));
        if let Err(f) = r {
            if self.block.load(Ordering::SeqCst) != code {
                log::warn("Die Internetsperre ließ sich nicht ändern", f);
            }
        }
        self.block.store(code, Ordering::SeqCst);
        r.map_err(|_| "windows")
    }
}
