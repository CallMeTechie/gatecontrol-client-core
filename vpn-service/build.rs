//! Windows: Versionsangaben und Manifest, Bibliotheken nur aus dem Systemordner.

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    // Die Nummer dieser Fassung: Der Installer der App setzt sie, größer heißt neuer (src/setup.rs)
    println!("cargo:rerun-if-env-changed=GC_VPN_NUMBER");
    let number = std::env::var("GC_VPN_NUMBER").ok().filter(|n| n.parse::<u64>().is_ok_and(|n| n > 0)).unwrap_or("1".into());
    println!("cargo:rustc-env=GC_VPN_NUMBER={number}");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    if std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc") {
        // LOAD_LIBRARY_SEARCH_SYSTEM32 schon für die fest gebundenen Bibliotheken, nicht erst ab main()
        println!("cargo:rustc-link-arg-bins=/DEPENDENTLOADFLAG:0x800");
    }
    // Der Notausgang braucht Administratorrechte und die Fenster von Windows; alles andere nimmt, was es bekommt.
    resources("", "GateControl – Dienst für das VPN", "gc-vpn-service.exe", "asInvoker");
    resources("gc-vpn-unblock", "GateControl: Internetsperre aufheben", "gc-vpn-unblock.exe", "requireAdministrator");
    resources("gc-vpn-setup", "GateControl – Dienst für das VPN einrichten", "gc-vpn-setup.exe", "requireAdministrator");
}

/// `only`: für dieses Programm; leer: für alle anderen
fn resources(only: &str, about: &str, file: &str, level: &str) {
    let mut res = winresource::WindowsResource::new();
    res.set("ProductName", "GateControl")
        .set("FileDescription", about)
        .set("CompanyName", "GateControl")
        .set("LegalCopyright", "Copyright 2026 GateControl")
        .set("OriginalFilename", file)
        .set_manifest(&format!(
            r#"<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
<dependency><dependentAssembly><assemblyIdentity type="win32" name="Microsoft.Windows.Common-Controls" version="6.0.0.0"
processorArchitecture="*" publicKeyToken="6595b64144ccf1df" language="*"/></dependentAssembly></dependency>
<trustInfo xmlns="urn:schemas-microsoft-com:asm.v3"><security><requestedPrivileges>
<requestedExecutionLevel level="{level}" uiAccess="false"/>
</requestedPrivileges></security></trustInfo>
<application xmlns="urn:schemas-microsoft-com:asm.v3"><windowsSettings>
<dpiAwareness xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">PerMonitorV2</dpiAwareness>
<longPathAware xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">true</longPathAware>
</windowsSettings></application>
</assembly>"#
        ));
    let done = if only.is_empty() { ["gc-vpn-service", "gc-vpn-probe"].iter().try_for_each(|b| res.compile_for(b)) } else { res.compile_for(only) };
    if let Err(e) = done {
        println!("cargo:warning=Windows-Ressourcen nicht eingebunden: {e}");
    }
}
