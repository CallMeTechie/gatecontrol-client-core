//! Der Tunnel: wireguard.dll neben der exe, Adresse und DNS über iphlpapi statt über netsh.

use super::{check, failed, wide, Failed};
use crate::conf::{self, Conf};
use std::ffi::c_void;
use std::path::Path;
use std::sync::Mutex;
use windows::core::{s, GUID, PCSTR, PCWSTR, PWSTR};
use windows::Win32::Foundation::GetLastError;
use windows::Win32::NetworkManagement::IpHelper::*;
use windows::Win32::NetworkManagement::Ndis::NET_LUID_LH;
use windows::Win32::Networking::WinSock::*;
use windows::Win32::System::LibraryLoader::*;

const ADAPTER: GUID = GUID::from_u128(0x6b0f5a0e_2f0c_4c61_9a55_3f6f0f0d7e11);

type Create = unsafe extern "system" fn(PCWSTR, PCWSTR, *const GUID) -> *mut c_void;
type Close = unsafe extern "system" fn(*mut c_void);
type Luid = unsafe extern "system" fn(*mut c_void, *mut NET_LUID_LH);
type SetState = unsafe extern "system" fn(*mut c_void, i32) -> i32;
type SetConf = unsafe extern "system" fn(*mut c_void, *const c_void, u32) -> i32;
type GetConf = unsafe extern "system" fn(*mut c_void, *mut c_void, *mut u32) -> i32;
type Logger = unsafe extern "system" fn(i32, u64, PCWSTR);
type SetLogger = unsafe extern "system" fn(Logger);
type Version = unsafe extern "system" fn() -> u32;
type DeleteDriver = unsafe extern "system" fn() -> i32;

/// Die letzten Meldungen von wireguard.dll (Fehler und Warnungen), für das Ergebnis des Versuchs.
pub static LOG: Mutex<Vec<String>> = Mutex::new(Vec::new());

unsafe extern "system" fn log(level: i32, _time: u64, text: PCWSTR) {
    let line = format!("{level} {}", text.to_string().unwrap_or_default());
    if let Ok(mut l) = LOG.lock() {
        if l.len() >= 40 {
            l.remove(0);
        }
        l.push(line);
    }
}

#[derive(Clone, Copy)]
pub struct Dll {
    create: Create,
    close: Close,
    luid: Luid,
    set_state: SetState,
    set_conf: SetConf,
    get_conf: GetConf,
    version: Version,
    delete_driver: DeleteDriver,
}

impl Dll {
    #[allow(clippy::missing_transmute_annotations)] // das Ziel steht da, die Quelle ist immer FARPROC
    pub fn load(file: &Path) -> Result<Dll, Failed> {
        let name = wide(file);
        let flags = LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32;
        let module = unsafe { LoadLibraryExW(PCWSTR(name.as_ptr()), None, flags) }.map_err(failed("load"))?;
        let f = |name: PCSTR| unsafe { GetProcAddress(module, name) }.ok_or(Failed("load", 127));
        // SAFETY: Namen und Formen aus wireguard.h
        unsafe {
            std::mem::transmute::<_, SetLogger>(f(s!("WireGuardSetLogger"))?)(log);
            Ok(Dll {
                create: std::mem::transmute::<_, Create>(f(s!("WireGuardCreateAdapter"))?),
                close: std::mem::transmute::<_, Close>(f(s!("WireGuardCloseAdapter"))?),
                luid: std::mem::transmute::<_, Luid>(f(s!("WireGuardGetAdapterLUID"))?),
                set_state: std::mem::transmute::<_, SetState>(f(s!("WireGuardSetAdapterState"))?),
                set_conf: std::mem::transmute::<_, SetConf>(f(s!("WireGuardSetConfiguration"))?),
                get_conf: std::mem::transmute::<_, GetConf>(f(s!("WireGuardGetConfiguration"))?),
                version: std::mem::transmute::<_, Version>(f(s!("WireGuardGetRunningDriverVersion"))?),
                delete_driver: std::mem::transmute::<_, DeleteDriver>(f(s!("WireGuardDeleteDriver"))?),
            })
        }
    }

    /// 0: kein Treiber geladen.
    pub fn driver(&self) -> u32 {
        unsafe { (self.version)() }
    }

    pub fn delete_driver(&self) -> bool {
        unsafe { (self.delete_driver)() != 0 }
    }
}

pub struct Tunnel {
    dll: Dll,
    adapter: *mut c_void,
    pub luid: u64,
}

// SAFETY: Der Adapter gehört nur diesem Wert, benutzt wird er unter der Sperre des Dienstes.
unsafe impl Send for Tunnel {}

impl Tunnel {
    pub fn up(dll: Dll, c: &Conf) -> Result<Tunnel, Failed> {
        let (name, kind) = (wide("GateControl Versuch"), wide("GateControl"));
        let last = |step| Failed(step, unsafe { GetLastError() }.0);
        let adapter = unsafe { (dll.create)(PCWSTR(name.as_ptr()), PCWSTR(kind.as_ptr()), &ADAPTER) };
        if adapter.is_null() {
            return Err(last("adapter"));
        }
        let mut luid = NET_LUID_LH::default();
        unsafe { (dll.luid)(adapter, &mut luid) };
        // ab hier schließt Drop den Adapter, auch wenn ein Schritt scheitert
        let t = Tunnel { dll, adapter, luid: unsafe { luid.Value } };
        let words = conf::encode(c);
        if unsafe { (dll.set_conf)(adapter, words.as_ptr().cast(), (words.len() * 8) as u32) } == 0 {
            return Err(last("config"));
        }
        if unsafe { (dll.set_state)(adapter, 1) } == 0 {
            return Err(last("state"));
        }
        let mut row = MIB_UNICASTIPADDRESS_ROW::default();
        unsafe { InitializeUnicastIpAddressEntry(&mut row) };
        row.InterfaceLuid = luid;
        row.Address.Ipv4 = SOCKADDR_IN { sin_family: AF_INET, sin_port: 0, sin_addr: c.address.into(), sin_zero: [0; 8] };
        row.OnLinkPrefixLength = c.prefix;
        row.DadState = IpDadStatePreferred;
        check("address", unsafe { CreateUnicastIpAddressEntry(&row) }.0)?;
        let mut dns = wide(c.dns.to_string());
        let settings = DNS_INTERFACE_SETTINGS {
            Version: DNS_INTERFACE_SETTINGS_VERSION1,
            Flags: DNS_SETTING_NAMESERVER as u64,
            NameServer: PWSTR(dns.as_mut_ptr()),
            ..Default::default()
        };
        check("dns", unsafe { SetInterfaceDnsSettings(ADAPTER, &settings) }.0)?;
        Ok(t)
    }

    /// (Handshake war da, gesendet, empfangen)
    pub fn stats(&self) -> Option<(bool, u64, u64)> {
        let mut words = vec![0u64; 512];
        let mut size = (words.len() * 8) as u32;
        if unsafe { (self.dll.get_conf)(self.adapter, words.as_mut_ptr().cast(), &mut size) } == 0 {
            return None;
        }
        conf::stats(&words[..size as usize / 8]).map(|(at, tx, rx)| (at != 0, tx, rx))
    }
}

impl Drop for Tunnel {
    fn drop(&mut self) {
        unsafe { (self.dll.close)(self.adapter) };
    }
}
