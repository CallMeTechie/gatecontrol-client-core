//! Die Fenster des Notausgangs (`src/bin/gc-vpn-unblock.rs`): was sie sagen.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Case {
    /// Die Frage vorher. `prescribed`: Der Server schreibt die Sperre vor.
    Ask {
        prescribed: bool,
    },
    /// Aufgehoben. `runs`: Der Dienst läuft wieder.
    Done {
        runs: bool,
    },
    Failed {
        step: &'static str,
        code: u32,
    },
    /// Es gab keine
    Nothing,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Window {
    pub title: &'static str,
    pub head: &'static str,
    pub text: String,
    /// Nur bei der Frage: der Knopf, der aufhebt
    pub go: Option<&'static str>,
    pub close: &'static str,
}

pub fn window(c: Case, german: bool) -> Window {
    let t = |de: &'static str, en: &'static str| if german { de } else { en };
    let (head, text) = match c {
        Case::Ask { prescribed } => {
            let after = t(
                "Danach kommen alle Programme wieder ins Internet, auch ohne VPN. Die Sperre kommt zurück, sobald das VPN wieder verbunden ist.",
                "After that, all programs can reach the internet again, even without the VPN. The block returns as soon as the VPN is connected again.",
            );
            let server = t(
                "Dein GateControl-Server schreibt die Sperre für diesen PC vor. Aufheben kannst du sie trotzdem, der Server erfährt davon, sobald die App wieder läuft.",
                "Your GateControl server requires the block on this PC. You can lift it all the same; the server is told as soon as the app runs again.",
            );
            (t("Internetsperre aufheben?", "Lift the internet block?"), if prescribed { format!("{server}\n\n{after}") } else { after.into() })
        }
        Case::Done { runs } => {
            let text = if runs {
                t(
                    "Das Internet ist wieder frei. Verbinde das VPN in der App, wenn du es wieder brauchst.",
                    "The internet is free again. Connect the VPN in the app when you need it.",
                )
            } else {
                t(
                    "Das Internet ist wieder frei. Der Dienst für das VPN ließ sich aber nicht wieder starten. Starte den PC neu, bevor du das VPN verbindest.",
                    "The internet is free again. The VPN service could not be started again, though. Restart the PC before you connect the VPN.",
                )
            };
            (t("Die Internetsperre ist aufgehoben", "The internet block is lifted"), text.into())
        }
        Case::Failed { step, code } => {
            let next = t(
                "Starte den PC neu und versuche es noch einmal. Hilft das nicht, deinstalliere GateControl und starte den PC dann noch einmal neu: Ohne den Dienst setzt Windows die Sperre nicht wieder ein.",
                "Restart the PC and try again. If that does not help, uninstall GateControl and restart the PC once more: without the service, Windows does not put the block back.",
            );
            (
                t("Die Internetsperre ließ sich nicht aufheben", "The internet block could not be lifted"),
                format!("{next}\n\n{} {step} {code}", t("Fehler:", "Error:")),
            )
        }
        Case::Nothing => (
            t("Es gibt keine Internetsperre", "There is no internet block"),
            t(
                "GateControl sperrt das Internet gerade nicht. Kommst du trotzdem nicht ins Internet, liegt es an etwas anderem.",
                "GateControl does not block the internet right now. If you still cannot get online, something else is the reason.",
            )
            .into(),
        ),
    };
    let ask = matches!(c, Case::Ask { .. });
    Window {
        title: t("GateControl: Internetsperre aufheben", "GateControl: lift the internet block"),
        head,
        text,
        go: ask.then_some(t("Aufheben", "Lift it")),
        close: if ask { t("Abbrechen", "Cancel") } else { t("Schließen", "Close") },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn says_what_is_and_what_comes_next() {
        for german in [true, false] {
            let w = |c| window(c, german);
            let all = [
                Case::Ask { prescribed: false },
                Case::Ask { prescribed: true },
                Case::Done { runs: true },
                Case::Done { runs: false },
                Case::Failed { step: "filter_open", code: 1753 },
                Case::Nothing,
            ];
            let texts: std::collections::HashSet<String> = all.iter().map(|c| w(*c).text).collect();
            assert_eq!(texts.len(), all.len());
            assert!(all.iter().all(|c| w(*c).go.is_some() == matches!(c, Case::Ask { .. })));
            assert!(w(all[4]).text.ends_with("filter_open 1753"));
            assert!(w(all[1]).text.ends_with(&w(all[0]).text), "vorgeschrieben: dasselbe und mehr");
        }
    }
}
