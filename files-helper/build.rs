//! Windows: Versionsangaben und Manifest (nie erhöht starten), Bibliotheken nur aus dem Systemordner.

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    if std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc") {
        // LOAD_LIBRARY_SEARCH_SYSTEM32 schon für die fest gebundenen Bibliotheken, nicht erst ab main()
        println!("cargo:rustc-link-arg-bins=/DEPENDENTLOADFLAG:0x800");
    }
    let mut res = winresource::WindowsResource::new();
    res.set("ProductName", "GateControl")
        .set("FileDescription", "GateControl – Dateien der angemeldeten Person")
        .set("CompanyName", "GateControl")
        .set("LegalCopyright", "Copyright 2026 GateControl")
        .set("OriginalFilename", "gc-files-helper.exe")
        .set_manifest(
            r#"<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
<trustInfo xmlns="urn:schemas-microsoft-com:asm.v3"><security><requestedPrivileges>
<requestedExecutionLevel level="asInvoker" uiAccess="false"/>
</requestedPrivileges></security></trustInfo>
<application xmlns="urn:schemas-microsoft-com:asm.v3"><windowsSettings>
<longPathAware xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">true</longPathAware>
</windowsSettings></application>
</assembly>"#,
        );
    if let Err(e) = res.compile() {
        println!("cargo:warning=Windows-Ressourcen nicht eingebunden: {e}");
    }
}
