//! gc-vpn-unblock.exe: der Notausgang. Hebt die Internetsperre auf, mit Administratorrechten (Windows fragt) und ohne Angaben.

#![cfg_attr(windows, windows_subsystem = "windows")]

#[cfg(not(windows))]
fn main() {}

#[cfg(windows)]
fn main() {
    use gc_vpn::exit::Case;
    use gc_vpn::store::Store;
    use gc_vpn::win::{block, folder, rescue};
    if block::is_on() == Ok(false) {
        show(Case::Nothing);
        return;
    }
    let prescribed = folder::place().ok().and_then(|d| Store::new(&d).load().ok()).and_then(|k| k.policy).is_some_and(|p| p.kill_switch);
    if !show(Case::Ask { prescribed }) {
        return;
    }
    show(match rescue::run() {
        Ok(runs) => Case::Done { runs },
        Err(f) => Case::Failed { step: f.0, code: f.1 },
    });
}

/// → ob aufgehoben werden soll
#[cfg(windows)]
fn show(c: gc_vpn::exit::Case) -> bool {
    use gc_vpn::exit::{window, Case};
    use gc_vpn::win::wide;
    use windows::core::PCWSTR;
    use windows::Win32::Globalization::GetUserDefaultUILanguage;
    use windows::Win32::UI::Controls::*;
    use windows::Win32::UI::WindowsAndMessaging::IDCANCEL;
    const GO: i32 = 100;
    let w = window(c, unsafe { GetUserDefaultUILanguage() } & 0x3ff == 7);
    let [title, head, text, close] = [w.title, w.head, &w.text, w.close].map(wide);
    let go = w.go.map(wide);
    // „Abbrechen“ und „Schließen“ sind dasselbe wie Esc und das Kreuz; vorausgewählt sind sie immer
    let buttons: Vec<TASKDIALOG_BUTTON> = go
        .iter()
        .map(|g| TASKDIALOG_BUTTON { nButtonID: GO, pszButtonText: PCWSTR(g.as_ptr()) })
        .chain([TASKDIALOG_BUTTON { nButtonID: IDCANCEL.0, pszButtonText: PCWSTR(close.as_ptr()) }])
        .collect();
    let config = TASKDIALOGCONFIG {
        cbSize: std::mem::size_of::<TASKDIALOGCONFIG>() as u32,
        dwFlags: TDF_ALLOW_DIALOG_CANCELLATION | TDF_SIZE_TO_CONTENT,
        pszWindowTitle: PCWSTR(title.as_ptr()),
        Anonymous1: TASKDIALOGCONFIG_0 {
            pszMainIcon: match c {
                Case::Ask { .. } => TD_WARNING_ICON,
                Case::Failed { .. } => TD_ERROR_ICON,
                _ => TD_INFORMATION_ICON,
            },
        },
        pszMainInstruction: PCWSTR(head.as_ptr()),
        pszContent: PCWSTR(text.as_ptr()),
        cButtons: buttons.len() as u32,
        pButtons: buttons.as_ptr(),
        nDefaultButton: IDCANCEL.0,
        ..Default::default()
    };
    let mut chosen = 0;
    let _ = unsafe { TaskDialogIndirect(&config, Some(&mut chosen), None, None) };
    chosen == GO
}
