//! gc-files-helper: liest gewählte Dateien und speichert in „Downloads“ mit den Rechten der angemeldeten Person.
//!
//! Die App läuft mit Administratorrechten, die Ordner einer Person kann aber jedes ihrer Programme umlenken
//! (Junction, Symlink). Täte der Client das selbst, läse und schriebe er dann mit Administratorrechten woanders.
//!
//!   gc-files-helper.exe launch   vom Client gestartet (erhöht): startet sich selbst mit den Rechten des Explorers
//!                                dieser Sitzung, gibt stdin und stdout weiter und wartet (launch.rs)
//!   gc-files-helper.exe run      die Arbeit: Aufträge auf stdin, Antworten auf stdout (serve.rs, PROTOCOL.md)

mod files;
#[cfg(windows)]
mod launch;
mod serve;
mod sys;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let code = match args.first().map(String::as_str) {
        Some("run") => serve::run(),
        #[cfg(windows)]
        Some("launch") => launch::run(&args[1..]),
        #[cfg(all(windows, feature = "test-hooks"))]
        Some("handles") => launch::print_handles(),
        Some("--version") => {
            println!("gc-files-helper {}", env!("CARGO_PKG_VERSION"));
            0
        }
        _ => 2,
    };
    std::process::exit(code);
}
