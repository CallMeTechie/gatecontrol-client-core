//! Fragen an den Server über WinHTTP. Das Zertifikat prüft Windows, ohne Ausnahme; Weiterleitungen werden nicht verfolgt.

use super::tunnel::{name_servers, NAMES};
use super::{failed, log, wide, Failed};
use crate::access::{Answer, Ask, NoAnswer};
use crate::dns;
use crate::reach::Reach;
use crate::store::Secret;
use std::ffi::c_void;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{mpsc, Arc, Mutex, PoisonError};
use std::time::Duration;
use windows::core::{w, PCWSTR, PWSTR};
use windows::Win32::Foundation::*;
use windows::Win32::Networking::WinHttp::*;
use windows::Win32::Networking::WinSock::SOCKADDR_INET;
use windows::Win32::Security::Cryptography::{BCryptHash, BCRYPT_SHA256_ALG_HANDLE};
use windows::Win32::System::Registry::{RegGetValueW, HKEY_LOCAL_MACHINE, RRF_RT_REG_SZ, RRF_SUBKEY_WOW6464KEY};

/// So lange darf eine Frage höchstens dauern, und so groß darf die Antwort sein
const WHOLE: Duration = Duration::from_secs(30);
const STEP_MS: i32 = 10_000;
const LARGEST: usize = 256 * 1024;

/// Eine Frage, die nach `WHOLE` endet, gleich in welchem Schritt: Dann schließt ein eigener Faden sie, und der Schritt kehrt zurück.
struct Limited {
    request: Arc<Mutex<Option<Http>>>,
    _done: mpsc::Sender<()>,
}

impl Limited {
    fn new(r: Http) -> std::io::Result<Limited> {
        let request = Arc::new(Mutex::new(Some(r)));
        let (done, over) = mpsc::channel::<()>();
        let same = request.clone();
        std::thread::Builder::new().spawn(move || {
            if over.recv_timeout(WHOLE) == Err(mpsc::RecvTimeoutError::Timeout) {
                drop(same.lock().unwrap_or_else(PoisonError::into_inner).take());
            }
        })?;
        Ok(Limited { request, _done: done })
    }
    /// Für den nächsten Schritt, oder die Zeit ist um
    fn get(&self) -> windows::core::Result<*mut c_void> {
        self.request.lock().unwrap_or_else(PoisonError::into_inner).as_ref().map(|r| r.0).ok_or_else(|| ERROR_TIMEOUT.into())
    }
}

/// Schließt sich von selbst
struct Http(*mut c_void);
// SAFETY: Ein Handle von WinHTTP gilt im ganzen Prozess, und schließen darf es jeder Faden
unsafe impl Send for Http {}
impl Drop for Http {
    fn drop(&mut self) {
        let _ = unsafe { WinHttpCloseHandle(self.0) };
    }
}

pub struct Web {
    session: Http,
    /// Woran der Server den PC erkennt, wie bei der App: SHA-256 der MachineGuid
    machine: String,
    /// Woran die letzte Frage scheiterte (Fehlercode von Windows), 0: an nichts
    last: AtomicU32,
    reach: Arc<Reach>,
}
// SAFETY: Eine WinHTTP-Sitzung darf aus mehreren Threads benutzt werden
unsafe impl Send for Web {}
unsafe impl Sync for Web {}

fn machine() -> Result<String, Failed> {
    let mut b = [0u16; 128];
    let mut n = std::mem::size_of_val(&b) as u32;
    let r = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            w!(r"SOFTWARE\Microsoft\Cryptography"),
            w!("MachineGuid"),
            RRF_RT_REG_SZ | RRF_SUBKEY_WOW6464KEY,
            None,
            Some(b.as_mut_ptr().cast()),
            Some(&mut n),
        )
    };
    if r != ERROR_SUCCESS {
        return Err(Failed("machine", r.0));
    }
    let all = String::from_utf16_lossy(&b[..n as usize / 2]);
    let id = all.trim_end_matches('\0').trim();
    let mut hash = [0u8; 32];
    let r = unsafe { BCryptHash(BCRYPT_SHA256_ALG_HANDLE, None, id.as_bytes(), &mut hash) };
    if r.is_err() {
        return Err(Failed("machine_hash", r.0 as u32));
    }
    Ok(hash.iter().map(|b| format!("{b:02x}")).collect())
}

fn set(h: &Http, option: u32, value: u32) -> windows::core::Result<()> {
    unsafe { WinHttpSetOption(Some(h.0), option, Some(&value.to_ne_bytes())) }
}

impl Web {
    pub fn new(reach: Arc<Reach>) -> Result<Web, Failed> {
        let machine = machine()?;
        // der Proxy des Systems, nicht der einer Person
        let h = unsafe { WinHttpOpen(w!("gc-vpn-service"), WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY, PCWSTR::null(), PCWSTR::null(), 0) };
        if h.is_null() {
            return Err(failed("http")(windows::core::Error::from_thread()));
        }
        let session = Http(h);
        set(&session, WINHTTP_OPTION_SECURE_PROTOCOLS, WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2 | WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_3)
            .or_else(|_| set(&session, WINHTTP_OPTION_SECURE_PROTOCOLS, WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2))
            .map_err(failed("http_tls"))?;
        unsafe { WinHttpSetTimeouts(session.0, STEP_MS, STEP_MS, STEP_MS, STEP_MS) }.map_err(failed("http_time"))?;
        Ok(Web { session, machine, last: AtomicU32::new(0), reach })
    }

    fn ask(&self, server: &str, path: &str, key: &Secret, etag: Option<&str>) -> windows::core::Result<Answer> {
        let gone = || windows::core::Error::from(ERROR_WINHTTP_INVALID_URL_CODE);
        // `server` hat crate::access::origin schon geprüft
        let host = server.strip_prefix("https://").ok_or_else(gone)?;
        let (host, port) = match host.rsplit_once(':') {
            Some((h, p)) if !p.ends_with(']') => (h, p.parse().map_err(|_| gone())?),
            _ => (host, 443u16),
        };
        let go = |at: Option<IpAddr>| self.ask_at(host, port, at, path, key, etag);
        let resolve = |name: &str| dns::lookup(name, &name_servers(), NAMES);
        self.reach.ask(host, port, &resolve, &go, &|e| of(e) == NoAnswer::Network)
    }

    /// `at`: unter dieser Adresse, ohne nach dem Namen zu fragen. Geprüft wird das Zertifikat trotzdem für den Namen.
    fn ask_at(&self, name: &str, port: u16, at: Option<IpAddr>, path: &str, key: &Secret, etag: Option<&str>) -> windows::core::Result<Answer> {
        let (host, path) = (wide(name), wide(path));
        unsafe {
            let c = handle(WinHttpConnect(self.session.0, PCWSTR(host.as_ptr()), port, 0))?;
            let r = handle(WinHttpOpenRequest(c.0, w!("GET"), PCWSTR(path.as_ptr()), PCWSTR::null(), PCWSTR::null(), std::ptr::null(), WINHTTP_FLAG_SECURE))?;
            if let Some(at) = at {
                let at: Vec<u8> = wide(at.to_string()).iter().flat_map(|c| c.to_ne_bytes()).collect();
                WinHttpSetOption(Some(r.0), WINHTTP_OPTION_RESOLUTION_HOSTNAME, Some(&at))?;
            }
            set(&r, WINHTTP_OPTION_REDIRECT_POLICY, WINHTTP_OPTION_REDIRECT_POLICY_NEVER)?;
            set(&r, WINHTTP_OPTION_DISABLE_FEATURE, WINHTTP_DISABLE_COOKIES | WINHTTP_DISABLE_AUTHENTICATION | WINHTTP_DISABLE_REDIRECTS)?;
            // Sperrlisten, wenn sie zu haben sind. Ein Windows, das „nicht erreichbar“ nicht übergehen kann, fragt sie nicht ab.
            if set(&r, WINHTTP_OPTION_IGNORE_CERT_REVOCATION_OFFLINE, 1).is_ok() {
                set(&r, WINHTTP_OPTION_ENABLE_FEATURE, WINHTTP_ENABLE_SSL_REVOCATION)?;
            }
            let mut head = format!("X-API-Token: {}\r\nX-Machine-Fingerprint: {}\r\nAccept: application/json\r\n", key.0, self.machine);
            if let Some(e) = etag {
                head.push_str(&format!("If-None-Match: {e}\r\n"));
            }
            let head: Vec<u16> = head.encode_utf16().collect();
            let r = Limited::new(r).map_err(windows::core::Error::from)?;
            WinHttpSendRequest(r.get()?, Some(&head), None, 0, 0, 0)?;
            WinHttpReceiveResponse(r.get()?, std::ptr::null_mut())?;

            if let Some((ip, _)) = remote(r.get()?).filter(|(_, p)| *p == port) {
                self.reach.answered(name, ip); // nicht über einen Proxy
            }
            let mut status = 0u32;
            let mut n = 4u32;
            let what = WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER;
            WinHttpQueryHeaders(r.get()?, what, PCWSTR::null(), Some((&raw mut status).cast()), &mut n, std::ptr::null_mut())?;
            let mut body = Vec::new();
            let mut part = [0u8; 16 * 1024];
            loop {
                let mut got = 0u32;
                WinHttpReadData(r.get()?, part.as_mut_ptr().cast(), part.len() as u32, &mut got)?;
                if got == 0 {
                    break;
                }
                body.extend_from_slice(&part[..got as usize]);
                if body.len() > LARGEST {
                    return Err(ERROR_BUFFER_OVERFLOW.into());
                }
            }
            Ok(Answer { status: status as u16, etag: header(r.get()?, WINHTTP_QUERY_ETAG), body })
        }
    }
}

const ERROR_WINHTTP_INVALID_URL_CODE: WIN32_ERROR = WIN32_ERROR(ERROR_WINHTTP_INVALID_URL);

fn handle(h: *mut c_void) -> windows::core::Result<Http> {
    if h.is_null() {
        Err(windows::core::Error::from_thread())
    } else {
        Ok(Http(h))
    }
}

fn header(r: *mut c_void, which: u32) -> Option<String> {
    let mut b = [0u16; 256];
    let mut n = std::mem::size_of_val(&b) as u32;
    unsafe {
        WinHttpQueryHeaders(r, which, PCWSTR::null(), Some(b.as_mut_ptr().cast()), &mut n, std::ptr::null_mut()).ok()?;
        PWSTR(b.as_mut_ptr()).to_string().ok()
    }
}

impl Ask for Web {
    fn get(&self, server: &str, path: &str, key: &Secret, etag: Option<&str>) -> Result<Answer, NoAnswer> {
        let r = self.ask(server, path, key, etag);
        let code = r.as_ref().err().map_or(0, |e| e.code().0 as u32 & 0xffff);
        // einmal je Grund, nicht bei jeder Frage
        if self.last.swap(code, Ordering::SeqCst) != code && code != 0 {
            log::warn("Der Server ist nicht zu fragen", Failed("http", code));
        }
        r.map_err(|e| of(&e))
    }
}

fn of(e: &windows::core::Error) -> NoAnswer {
    let certificate = [
        ERROR_WINHTTP_SECURE_FAILURE,
        ERROR_WINHTTP_SECURE_INVALID_CERT,
        ERROR_WINHTTP_SECURE_INVALID_CA,
        ERROR_WINHTTP_SECURE_CERT_DATE_INVALID,
        ERROR_WINHTTP_SECURE_CERT_CN_INVALID,
        ERROR_WINHTTP_SECURE_CERT_REVOKED,
        ERROR_WINHTTP_SECURE_CERT_WRONG_USAGE,
    ];
    if certificate.contains(&(e.code().0 as u32 & 0xffff)) {
        NoAnswer::Certificate
    } else {
        NoAnswer::Network
    }
}

/// Mit wem wirklich gesprochen wurde
fn remote(r: *mut c_void) -> Option<(IpAddr, u16)> {
    let mut i = WINHTTP_CONNECTION_INFO { cbSize: std::mem::size_of::<WINHTTP_CONNECTION_INFO>() as u32, ..Default::default() };
    let mut n = i.cbSize;
    unsafe { WinHttpQueryOption(r, WINHTTP_OPTION_CONNECTION_INFO, Some((&raw mut i).cast()), &mut n) }.ok()?;
    // SAFETY: SOCKADDR_STORAGE nimmt jede Form auf
    let a = unsafe { &*(&raw const i.RemoteAddress).cast::<SOCKADDR_INET>() };
    let port = u16::from_be(unsafe { a.Ipv4.sin_port }); // bei IPv6 an derselben Stelle
    super::tunnel::address(a).map(|ip| (ip, port))
}
