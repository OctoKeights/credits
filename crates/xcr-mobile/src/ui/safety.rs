//! The Safeguards screen (from Settings): alerts, contacts and check words, envelopes, and the
//! duress PIN. Also the send screen's contact and envelope chips, and the review sheet's
//! recipient check. The wallet logic is shared with the desktop (`xcr_cli::wallet_safety`).

use egui::{RichText, Ui};
use xcr_cli::wallet_safety::{SafetyAction, envelope_rows, review_notes, unassigned_spends};
use xcr_sdk::{
    LimitStatus, MIN_DURESS_PIN_LEN, RecipientCheck, check_recipient, check_words,
    check_words_match, parse_decimal_xcr, utc_date_string,
};
use xcr_types::Amount;

use super::Review;
use super::theme::{BODY, Palette, SPACE_S};
use super::widgets::{self, Leading, Tone};
use crate::core::controller::safety::SafetyCommand;
use crate::core::{Command, Controller, Network, Snapshot};

/// Sections of the screen.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Section {
    #[default]
    Alerts,
    Contacts,
    Envelopes,
    Duress,
}

#[derive(Default)]
pub struct State {
    section: Section,
    contact_name: String,
    contact_address: String,
    check_their: String,
    check_mine: usize,
    check_typed: String,
    env_name: String,
    env_limit: String,
    passcode: String,
    pin: String,
    pin_again: String,
    decoy_words: String,
    off_passcode: String,
}

fn act(ctrl: &Controller, a: SafetyAction) {
    ctrl.send(Command::Safety(SafetyCommand::Notebook(a)));
}

fn mainnet(snap: &Snapshot) -> bool {
    snap.network == Network::Mainnet
}

/// The row on the Settings screen that opens Safeguards. Returns true when tapped.
pub fn entry_row(ui: &mut Ui, pal: &Palette, snap: &Snapshot) -> bool {
    if !snap.ready() {
        return false;
    }
    widgets::group_header(ui, pal, "Safeguards");
    let unseen = snap.safety.unseen;
    let trailing = if unseen > 0 {
        format!("{unseen} new ›")
    } else {
        "›".to_owned()
    };
    widgets::list_row(
        ui,
        pal,
        Leading::Icon("🔒", pal.btn, pal.tint),
        "Safeguards",
        "Alerts, contacts, envelopes and a duress PIN",
        &trailing,
        None,
    )
    .clicked()
}

/// The Safeguards screen.
pub fn show(ui: &mut Ui, pal: &Palette, snap: &Snapshot, ctrl: &Controller, st: &mut State) {
    if !snap.ready() {
        return;
    }
    widgets::segmented(
        ui,
        pal,
        &mut st.section,
        &[
            (Section::Alerts, "Alerts"),
            (Section::Contacts, "Contacts"),
            (Section::Envelopes, "Budget"),
            (Section::Duress, "Duress"),
        ],
    );
    match st.section {
        Section::Alerts => alerts(ui, pal, snap, ctrl),
        Section::Contacts => contacts(ui, pal, snap, ctrl, st),
        Section::Envelopes => envelopes(ui, pal, snap, ctrl, st),
        Section::Duress => duress(ui, pal, snap, ctrl, st),
    }
}

fn alerts(ui: &mut Ui, pal: &Palette, snap: &Snapshot, ctrl: &Controller) {
    let v = &snap.safety;
    if v.unseen > 0 {
        act(ctrl, SafetyAction::MarkAlertsSeen);
    }
    pal.card_frame(16, 16).show(ui, |ui| {
        ui.set_width(ui.available_width());
        widgets::card_title(ui, pal, "Alerts");
        widgets::note(
            ui,
            pal,
            "Money in and out of this wallet while the app is open, and envelopes nearing their limits.",
        );
        let mut a = v.notebook.alerts;
        for (label, on) in [
            ("Money in", &mut a.incoming),
            ("Money out", &mut a.outgoing),
            ("Envelope limits", &mut a.limits),
        ] {
            ui.horizontal(|ui| {
                widgets::switch(ui, pal, on);
                ui.label(RichText::new(label).size(BODY).color(pal.text));
            });
        }
        if a != v.notebook.alerts {
            act(ctrl, SafetyAction::SetAlerts(a));
        }
    });
    if v.alerts.is_empty() {
        widgets::empty_state(
            ui,
            pal,
            "🔔",
            "No alerts yet",
            "They appear here as money moves.",
        );
        return;
    }
    pal.card_frame(16, 16).show(ui, |ui| {
        ui.set_width(ui.available_width());
        for line in v.alerts.iter().take(20) {
            ui.add(egui::Label::new(RichText::new(line).size(BODY).color(pal.text)).wrap());
        }
    });
    if widgets::secondary(ui, pal, "Clear alerts").clicked() {
        act(ctrl, SafetyAction::ClearAlerts);
    }
}

fn my_addresses(snap: &Snapshot) -> Vec<(String, String)> {
    let mut v = vec![("My address".to_owned(), snap.short_address.clone())];
    if !snap.handle.is_empty() {
        v.push(("My handle".to_owned(), snap.handle.clone()));
    }
    if !snap.stealth_code.is_empty() {
        v.push(("My private code".to_owned(), snap.stealth_code.clone()));
    }
    if !snap.stealth_uri.is_empty() {
        v.push(("My private address".to_owned(), snap.stealth_uri.clone()));
    }
    v
}

fn contacts(ui: &mut Ui, pal: &Palette, snap: &Snapshot, ctrl: &Controller, st: &mut State) {
    let nb = &snap.safety.notebook;
    widgets::callout(
        ui,
        pal,
        Tone::Info,
        "Scammers plant addresses that start and end like ones you know. Before you send, the \
         review warns about a new recipient, and loudly about a look-alike of a contact or anyone \
         you've paid.",
    );
    pal.card_frame(16, 16).show(ui, |ui| {
        ui.set_width(ui.available_width());
        widgets::card_title(ui, pal, "Contacts");
        if nb.contacts.is_empty() {
            widgets::note(ui, pal, "No contacts yet.");
        }
        for c in &nb.contacts {
            let sub = if c.confirmed {
                format!("✔ Confirmed · {}", c.address)
            } else {
                c.address.clone()
            };
            if widgets::list_row(
                ui,
                pal,
                Leading::Avatar(&c.name),
                &c.name,
                &sub,
                "Check ›",
                None,
            )
            .clicked()
            {
                st.check_their = c.address.clone();
            }
        }
        widgets::field(ui, pal, "Name", &mut st.contact_name, "Maya");
        widgets::field(
            ui,
            pal,
            "Address",
            &mut st.contact_address,
            "@handle, xcr1_… or private address",
        );
        let ok = !st.contact_name.trim().is_empty()
            && xcr_sdk::parse_recipient(&st.contact_address).is_ok();
        let label = if st.contact_name.trim().is_empty() {
            "Enter a name"
        } else if !ok {
            "Enter their address"
        } else {
            "Save contact"
        };
        if widgets::primary(ui, pal, label, ok).clicked() {
            act(
                ctrl,
                SafetyAction::AddContact {
                    name: std::mem::take(&mut st.contact_name),
                    address: std::mem::take(&mut st.contact_address),
                },
            );
        }
    });
    check_words_card(ui, pal, snap, ctrl, st);
}

fn check_words_card(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    ctrl: &Controller,
    st: &mut State,
) {
    pal.card_frame(16, 16).show(ui, |ui| {
        ui.set_width(ui.available_width());
        widgets::card_title(ui, pal, "Check words");
        widgets::note(
            ui,
            pal,
            "Confirm each other's address without reading it out. You both enter your own \
             address and the other's; if both are right, you both see the same four words.",
        );
        let mine = my_addresses(snap);
        st.check_mine = st.check_mine.min(mine.len() - 1);
        let names: Vec<String> = mine.iter().map(|(l, _)| l.clone()).collect();
        if let Some(i) = widgets::chip_picker(ui, pal, "check_mine", &mine[st.check_mine].0, &names)
        {
            st.check_mine = i;
        }
        widgets::field(
            ui,
            pal,
            "Their address",
            &mut st.check_their,
            "Exactly as they gave it",
        );
        if xcr_sdk::parse_recipient(&st.check_their).is_err() {
            return;
        }
        let words = check_words(&mine[st.check_mine].1, &st.check_their);
        ui.add_space(SPACE_S);
        ui.vertical_centered(|ui| {
            ui.label(RichText::new(&words).size(24.0).strong().color(pal.text));
        });
        widgets::field(
            ui,
            pal,
            "Or type the words they read out",
            &mut st.check_typed,
            "four words",
        );
        if !st.check_typed.trim().is_empty() {
            if check_words_match(&words, &st.check_typed) {
                widgets::ok_line(ui, pal, "Same words");
            } else {
                widgets::error(ui, pal, "Different words: don't pay this address");
            }
        }
        let canon = xcr_sdk::canonical_address(&st.check_their);
        if snap
            .safety
            .notebook
            .contacts
            .iter()
            .any(|c| c.address == canon)
        {
            if widgets::success(ui, pal, "The words match: mark confirmed", true).clicked() {
                act(ctrl, SafetyAction::ConfirmContact(canon));
                st.check_typed.clear();
            }
        } else {
            widgets::note(
                ui,
                pal,
                "Save this address as a contact to mark it confirmed.",
            );
        }
    });
}

fn envelopes(ui: &mut Ui, pal: &Palette, snap: &Snapshot, ctrl: &Controller, st: &mut State) {
    let main = mainnet(snap);
    pal.card_frame(16, 16).show(ui, |ui| {
        ui.set_width(ui.available_width());
        widgets::card_title(ui, pal, "Envelopes");
        widgets::note(
            ui,
            pal,
            "Budget categories for what you send. Pick one on the Send screen. Kept on this \
             phone, encrypted with your wallet.",
        );
        for (name, spent, limit, status) in envelope_rows(&snap.safety, main) {
            let text = match limit {
                Some(l) => format!("{} of {} this month", snap.show(spent), snap.show(l)),
                None => format!("{} this month", snap.show(spent)),
            };
            widgets::kv(ui, pal, &name, RichText::new(text).color(pal.text));
            if let Some(l) = limit {
                let frac = (spent.bits() as f32 / l.bits().max(1) as f32).min(1.0);
                let color = match status {
                    LimitStatus::Over { .. } | LimitStatus::Reached => pal.red,
                    LimitStatus::Near { .. } => pal.gold,
                    _ => pal.progress_green,
                };
                ui.add(egui::ProgressBar::new(frac).fill(color).desired_height(6.0));
                if let Some(w) = status.warning(&name, limit) {
                    widgets::error(ui, pal, &w);
                }
            }
            if widgets::pill(ui, pal, "Remove").clicked() {
                act(ctrl, SafetyAction::RemoveEnvelope(name.clone()));
            }
        }
        widgets::field(ui, pal, "New envelope", &mut st.env_name, "Food");
        widgets::field(
            ui,
            pal,
            "Monthly limit in XCR (optional)",
            &mut st.env_limit,
            "200",
        );
        let limit = parse_decimal_xcr(st.env_limit.trim());
        let ok =
            !st.env_name.trim().is_empty() && (st.env_limit.trim().is_empty() || limit.is_some());
        let label = if st.env_name.trim().is_empty() {
            "Name the envelope"
        } else if !ok {
            "Enter a limit like 200"
        } else {
            "Add envelope"
        };
        if widgets::primary(ui, pal, label, ok).clicked() {
            act(
                ctrl,
                SafetyAction::AddEnvelope {
                    name: std::mem::take(&mut st.env_name),
                    limit,
                },
            );
            st.env_limit.clear();
        }
    });
    let open = unassigned_spends(&snap.safety, main);
    if open.is_empty() || snap.safety.notebook.envelopes.is_empty() {
        return;
    }
    widgets::group_header(ui, pal, "This month's sends without an envelope");
    let names: Vec<String> = snap
        .safety
        .notebook
        .envelopes
        .iter()
        .map(|e| e.name.clone())
        .collect();
    pal.card_frame(16, 16).show(ui, |ui| {
        ui.set_width(ui.available_width());
        for (index, s) in open.into_iter().take(15) {
            widgets::kv(
                ui,
                pal,
                &format!("{} · {}", utc_date_string(s.at_unix), s.to),
                RichText::new(snap.show(s.amount)).color(pal.text),
            );
            if let Some(i) =
                widgets::chip_picker(ui, pal, &format!("assign{index}"), "Put in…", &names)
            {
                act(
                    ctrl,
                    SafetyAction::AssignSpend {
                        index,
                        envelope: Some(names[i].clone()),
                    },
                );
            }
        }
    });
}

fn duress(ui: &mut Ui, pal: &Palette, snap: &Snapshot, ctrl: &Controller, st: &mut State) {
    let v = &snap.safety;
    widgets::callout(
        ui,
        pal,
        Tone::Info,
        "A duress PIN opens a decoy: a separate, real wallet with a small balance. If someone \
         forces you to unlock, enter the duress PIN instead of your passcode and they see only \
         the decoy. Nothing on screen or in the wallet file shows there's a second wallet.",
    );
    if let Some((addr, words)) = &v.new_decoy {
        pal.card_frame(16, 16).show(ui, |ui| {
            ui.set_width(ui.available_width());
            widgets::card_title(ui, pal, "Your decoy wallet");
            widgets::callout(
                ui,
                pal,
                Tone::Warning,
                "Write its 24 words down separately from your real ones. Send it a small amount \
                 and use it now and then, so it looks lived-in.",
            );
            widgets::kv(ui, pal, "Decoy address", RichText::new(addr).monospace());
            ui.add(egui::Label::new(RichText::new(words).monospace().color(pal.text)).wrap());
            if widgets::primary(ui, pal, "I've written these down", true).clicked() {
                act(ctrl, SafetyAction::DismissNewDecoy);
            }
        });
    }
    pal.card_frame(16, 16).show(ui, |ui| {
        ui.set_width(ui.available_width());
        widgets::card_title(ui, pal, "Duress PIN");
        if snap.biometric_unlock {
            widgets::callout(
                ui,
                pal,
                Tone::Warning,
                "Biometric unlock opens your real wallet. If you might be forced to unlock, turn \
                 it off in Settings.",
            );
        }
        if v.duress_on {
            widgets::ok_line(ui, pal, "Duress PIN is on.");
            widgets::password(ui, pal, "Passcode", &mut st.off_passcode);
            let can = !st.off_passcode.is_empty();
            let label = if can {
                "Turn off"
            } else {
                "Enter your passcode"
            };
            if widgets::secondary(ui, pal, label).clicked() && can {
                ctrl.send(Command::Safety(SafetyCommand::RemoveDuressPin {
                    passcode: std::mem::take(&mut st.off_passcode),
                }));
            }
            return;
        }
        widgets::password(ui, pal, "Your passcode", &mut st.passcode);
        widgets::password(ui, pal, "Duress PIN", &mut st.pin);
        widgets::password(ui, pal, "Duress PIN again", &mut st.pin_again);
        widgets::field(
            ui,
            pal,
            "Decoy's recovery words (optional)",
            &mut st.decoy_words,
            "Leave empty for a new decoy",
        );
        let (label, can) = if st.passcode.is_empty() {
            ("Enter your passcode".to_owned(), false)
        } else if st.pin.chars().count() < MIN_DURESS_PIN_LEN {
            (
                format!("Use a PIN of {MIN_DURESS_PIN_LEN}+ characters"),
                false,
            )
        } else if st.pin != st.pin_again {
            ("The PINs don't match".to_owned(), false)
        } else if st.pin == st.passcode {
            ("Use a PIN that isn't your passcode".to_owned(), false)
        } else if snap.busy.is_some() {
            ("Please wait…".to_owned(), false)
        } else {
            ("Turn on duress PIN".to_owned(), true)
        };
        if widgets::primary(ui, pal, &label, can).clicked() {
            ctrl.send(Command::Safety(SafetyCommand::SetDuressPin {
                passcode: std::mem::take(&mut st.passcode),
                pin: std::mem::take(&mut st.pin),
                decoy_words: std::mem::take(&mut st.decoy_words),
            }));
            st.pin_again.clear();
        }
        widgets::note(
            ui,
            pal,
            "Limits: someone with a copy of this phone's storage can try PINs offline, so a \
             longer PIN is safer. The decoy keeps no history on this phone between unlocks. See \
             \"Duress PIN\" in the Getting Started guide.",
        );
    });
}

// ---------------------------------------------------------------------------------------------
// Send screen and review
// ---------------------------------------------------------------------------------------------

/// Above the send form: pay a contact, choose an envelope, and see whether the recipient is
/// known, new or a look-alike.
pub fn send_extras(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    ctrl: &Controller,
    to: &mut String,
) {
    let nb = &snap.safety.notebook;
    if nb.contacts.is_empty() && nb.envelopes.is_empty() && to.trim().is_empty() {
        return;
    }
    ui.horizontal_wrapped(|ui| {
        if !nb.contacts.is_empty() {
            let names: Vec<String> = nb
                .contacts
                .iter()
                .map(|c| {
                    if c.confirmed {
                        format!("{} ✔", c.name)
                    } else {
                        c.name.clone()
                    }
                })
                .collect();
            if let Some(i) = widgets::chip_picker(ui, pal, "send_contact", "Contacts", &names) {
                *to = nb.contacts[i].address.clone();
            }
        }
        if !nb.envelopes.is_empty() {
            let mut names = vec!["No envelope".to_owned()];
            names.extend(nb.envelopes.iter().map(|e| e.name.clone()));
            let current = snap
                .safety
                .send_envelope
                .clone()
                .unwrap_or_else(|| "No envelope".to_owned());
            if let Some(i) = widgets::chip_picker(ui, pal, "send_envelope", &current, &names) {
                let pick = (i > 0).then(|| names[i].clone());
                act(ctrl, SafetyAction::ChooseEnvelope(pick));
            }
        }
    });
    if xcr_sdk::parse_recipient(to).is_err() {
        return;
    }
    match check_recipient(to, &nb.known_recipients()) {
        RecipientCheck::Known(k) => widgets::ok_line(
            ui,
            pal,
            &match (k.name, k.confirmed) {
                (Some(n), true) => format!("{n}, confirmed with check words"),
                (Some(n), false) => format!("Contact: {n}"),
                (None, _) => "You've paid this address before".to_owned(),
            },
        ),
        RecipientCheck::New => widgets::note(
            ui,
            pal,
            "New recipient: check the whole address with them before sending.",
        ),
        RecipientCheck::LookAlike { like, .. } => widgets::error(
            ui,
            pal,
            &format!(
                "Looks like {} but isn't the same address.",
                like.name
                    .map_or_else(|| "an address you've paid".to_owned(), |n| format!("{n}'s"))
            ),
        ),
    }
}

/// Adds the recipient check and the envelope to a send's review. A look-alike recipient puts its
/// warning first and renames the button.
pub(super) fn annotate(mut r: Review, snap: &Snapshot, to: &str, amount: Amount) -> Review {
    let notes = review_notes(&snap.safety, to, amount, mainnet(snap));
    for (k, v) in notes.lines {
        r = r.line(k, v);
    }
    for w in notes.warnings.into_iter().rev() {
        r.warnings.insert(0, w);
    }
    if notes.look_alike {
        r.confirm = "Send anyway".to_owned();
    }
    r
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_look_alike_review_warns_first_and_renames_the_button() {
        let mut snap = Snapshot::default();
        snap.safety
            .notebook
            .add_contact("Maya", "xcr1_9f2c41aa0b7e", 0)
            .unwrap();
        let r = Review::new("You're sending", "Send 5.00 XCR", Command::Refresh)
            .warn("Payments can't be undone.");
        let r = annotate(
            r,
            &snap,
            "xcr1_9f2000000b7e",
            Amount::from_credits(5).unwrap(),
        );
        assert_eq!(r.confirm, "Send anyway");
        assert!(r.warnings[0].contains("Maya's address"));
        assert_eq!(r.warnings.last().unwrap(), "Payments can't be undone.");

        // A known contact: a name, no warning.
        let r = Review::new("You're sending", "Send", Command::Refresh);
        let r = annotate(
            r,
            &snap,
            "xcr1_9f2c41aa0b7e",
            Amount::from_credits(5).unwrap(),
        );
        assert!(r.warnings.is_empty());
        assert!(r.lines.iter().any(|(k, v)| k == "Recipient" && v == "Maya"));
    }
}
