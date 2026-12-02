//! The Safeguards screen (from Security): On-Chain Safety Vaults (`VaultState` + WOTS+ Guardian
//! Cancel), Heartbeat Legacy Splits + 1-Tap Live Veto + Finalized-Only Legacy Gift Scanner,
//! Shamir `k`-of-`n` Guardian Share Backup, alerts, contacts and check words, envelopes, and the
//! duress PIN. Also the send screen's contact and envelope chips, and the review sheet's
//! recipient check.

use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use egui::{RichText, Ui};
use xcr_cli::guardian::GuardianStatus;
use xcr_cli::vault_and_legacy_cli::parse_legacy_recipient_specs;
use xcr_cli::wallet_safety::{SafetyAction, envelope_rows, review_notes, unassigned_spends};
use xcr_sdk::{
    DEFAULT_SAFETY_VAULT_TIMELOCK_MS, LimitStatus, MIN_DURESS_PIN_LEN, QrCode, RecipientCheck,
    check_recipient, check_words, check_words_match, encode_mnemonic_24, hex_encode,
    parse_decimal_xcr, utc_date_string,
};
use xcr_types::{Amount, MIN_BASE_FEE_BITS};
use xcr_ui::{Banner, Button, Card, Icon, ListRow, StatusChip, Tone as KitTone};

use super::Review;
use super::backup::word_grid;
use super::home::hours_minutes;
use super::theme::{BODY, CAPTION, Palette, SPACE_S, SUBHEAD};
use super::widgets::{self, Leading, Tone};
use crate::core::controller::safety::{EPOCHS_PER_DAY, SafetyCommand};
use crate::core::{Command, Controller, Network, Snapshot, plain_xcr};

const REFRESH_EVERY: Duration = Duration::from_secs(30);
const VAULT_TIMELOCK_HOURS: [u64; 3] = [24, 72, 168];
const INACTIVITY_DAY_CHOICES: [u64; 5] = [30, 90, 180, 365, 730];
const GRACE_DAY_CHOICES: [u64; 3] = [30, 60, 90];

/// Sections of the Safeguards screen.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Section {
    #[default]
    Alerts,
    Contacts,
    Envelopes,
    Duress,
    Vault,
    Legacy,
    Shamir,
}

/// Which input a Paste button in Safeguards fills.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PasteField {
    VaultDestination,
    LegacySpecs,
    ShamirShares,
}

pub struct State {
    pub(super) section: Section,
    pub(super) paste: Option<PasteField>,
    last_refresh: Option<(Instant, Network)>,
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
    // On-Chain Safety Vault:
    vault_deposit: String,
    vault_timelock_hours: u64,
    vault_withdraw: String,
    vault_destination: String,
    // Heartbeat Legacy Split:
    legacy_specs: String,
    legacy_inactivity_days: u64,
    legacy_grace_days: u64,
    show_executor_qr: bool,
    // Shamir k-of-n Guardian Share Backup:
    shamir_threshold: u8,
    shamir_total: u8,
    shamir_qr_index: Option<u8>,
    shamir_words_index: Option<u8>,
    shamir_combine_input: String,
    shamir_show_recovered_words: bool,
}

impl Default for State {
    fn default() -> Self {
        Self {
            section: Section::Alerts,
            paste: None,
            last_refresh: None,
            contact_name: String::new(),
            contact_address: String::new(),
            check_their: String::new(),
            check_mine: 0,
            check_typed: String::new(),
            env_name: String::new(),
            env_limit: String::new(),
            passcode: String::new(),
            pin: String::new(),
            pin_again: String::new(),
            decoy_words: String::new(),
            off_passcode: String::new(),
            vault_deposit: String::new(),
            vault_timelock_hours: 24,
            vault_withdraw: String::new(),
            vault_destination: String::new(),
            legacy_specs: String::new(),
            legacy_inactivity_days: 365,
            legacy_grace_days: 30,
            show_executor_qr: false,
            shamir_threshold: 2,
            shamir_total: 3,
            shamir_qr_index: None,
            shamir_words_index: None,
            shamir_combine_input: String::new(),
            shamir_show_recovered_words: false,
        }
    }
}

impl State {
    pub fn deliver_paste(&mut self, field: PasteField, text: &str) {
        let trimmed = text.trim().to_owned();
        match field {
            PasteField::VaultDestination => self.vault_destination = trimmed,
            PasteField::LegacySpecs => {
                if self.legacy_specs.trim().is_empty() {
                    self.legacy_specs = trimmed;
                } else {
                    self.legacy_specs.push('\n');
                    self.legacy_specs.push_str(&trimmed);
                }
            }
            PasteField::ShamirShares => {
                if self.shamir_combine_input.trim().is_empty() {
                    self.shamir_combine_input = trimmed;
                } else {
                    self.shamir_combine_input.push('\n');
                    self.shamir_combine_input.push_str(&trimmed);
                }
            }
        }
    }
}

fn act(ctrl: &Controller, a: SafetyAction) {
    ctrl.send(Command::Safety(SafetyCommand::Notebook(a)));
}

fn mainnet(snap: &Snapshot) -> bool {
    snap.network == Network::Mainnet
}

/// Prominent 1-Tap Live Veto Banner shown whenever `claim_started_epoch.is_some()` and the
/// policy has not finalized yet.
pub fn live_veto_banner(ui: &mut Ui, pal: &Palette, snap: &Snapshot, ctrl: &Controller) {
    let st = &snap.legacy.status;
    let (Some(started), None) = (st.claim_started_epoch, st.finalized_epoch) else {
        return;
    };
    let theme = widgets::th(ui, pal);
    let end_epoch = started.saturating_add(st.grace_epochs);
    let epochs_left = end_epoch.saturating_sub(st.active_epoch);
    let days_left = epochs_left / EPOCHS_PER_DAY;
    let detail = if days_left > 0 {
        format!(
            "A Legacy claim started at epoch {started} ({days_left}d / {epochs_left} epochs left in your grace window). Tap below to veto with zero fee."
        )
    } else {
        format!(
            "A Legacy claim started at epoch {started} ({epochs_left} epochs left in your grace window). Tap below to veto with zero fee."
        )
    };
    let b = Banner::danger("Legacy claim in progress — tap to veto")
        .icon(Icon::Security)
        .message(&detail)
        .action("Cancel Legacy Claim")
        .show(ui, &theme);
    if b.action_clicked && snap.busy.is_none() {
        ctrl.send(Command::Safety(SafetyCommand::CancelLegacyClaim));
    }
}

/// The Safeguards screen.
pub fn show(ui: &mut Ui, pal: &Palette, snap: &Snapshot, ctrl: &Controller, st: &mut State) {
    if !snap.ready() {
        return;
    }
    if matches!(st.section, Section::Vault | Section::Legacy) {
        let due = st
            .last_refresh
            .is_none_or(|(t, n)| t.elapsed() >= REFRESH_EVERY || n != snap.network);
        if due {
            st.last_refresh = Some((Instant::now(), snap.network));
            ctrl.send(Command::Safety(SafetyCommand::RefreshVaultAndLegacy));
        }
        ui.ctx().request_repaint_after(REFRESH_EVERY);
    }

    // Prominent 1-Tap Live Veto Banner across all Safeguards sections whenever a claim is open:
    live_veto_banner(ui, pal, snap, ctrl);

    ui.horizontal_wrapped(|ui| {
        for (sec, label) in [
            (Section::Vault, "Vault"),
            (Section::Legacy, "Legacy"),
            (Section::Shamir, "Shamir"),
            (Section::Alerts, "Alerts"),
            (Section::Contacts, "Contacts"),
            (Section::Envelopes, "Budget"),
            (Section::Duress, "Duress"),
        ] {
            if widgets::chip(ui, pal, label, st.section == sec).clicked() {
                st.section = sec;
            }
        }
    });
    match st.section {
        Section::Alerts => alerts(ui, pal, snap, ctrl),
        Section::Contacts => contacts(ui, pal, snap, ctrl, st),
        Section::Envelopes => envelopes(ui, pal, snap, ctrl, st),
        Section::Duress => duress(ui, pal, snap, ctrl, st),
        Section::Vault => safety_vault(ui, pal, snap, ctrl, st),
        Section::Legacy => legacy_split(ui, pal, snap, ctrl, st),
        Section::Shamir => shamir_backup(ui, pal, snap, ctrl, st),
    }
}

fn alerts(ui: &mut Ui, pal: &Palette, snap: &Snapshot, ctrl: &Controller) {
    let v = &snap.safety;
    if v.unseen > 0 {
        act(ctrl, SafetyAction::MarkAlertsSeen);
    }
    pal.card().show(ui, |ui| {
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
            widgets::switch_row(ui, pal, label, "", on);
        }
        if a != v.notebook.alerts {
            act(ctrl, SafetyAction::SetAlerts(a));
        }
    });
    if v.alerts.is_empty() {
        widgets::empty_state(
            ui,
            pal,
            xcr_ui::Icon::Notifications,
            "No alerts yet",
            "They appear here as money moves.",
        );
        return;
    }
    pal.card().show(ui, |ui| {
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
    pal.card().show(ui, |ui| {
        ui.set_width(ui.available_width());
        widgets::card_title(ui, pal, "Contacts");
        if nb.contacts.is_empty() {
            widgets::note(ui, pal, "No contacts yet.");
        }
        for c in &nb.contacts {
            let sub = if c.confirmed {
                format!("Confirmed · {}", c.address)
            } else {
                c.address.clone()
            };
            if widgets::list_row(
                ui,
                pal,
                Leading::Person(&c.name),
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
    pal.card().show(ui, |ui| {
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
    pal.card().show(ui, |ui| {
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
                    LimitStatus::Over { .. } | LimitStatus::Reached => pal.danger,
                    LimitStatus::Near { .. } => pal.warning,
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
    pal.card().show(ui, |ui| {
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
        pal.card().show(ui, |ui| {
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
    pal.card().show(ui, |ui| {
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
// On-Chain Safety Vault (`VaultState` + WOTS+ Guardian Cancel)
// ---------------------------------------------------------------------------------------------

fn safety_vault(ui: &mut Ui, pal: &Palette, snap: &Snapshot, ctrl: &Controller, st: &mut State) {
    let theme = widgets::th(ui, pal);
    let busy = snap.busy.is_some();
    let guardian_ready = matches!(snap.guardian.status, GuardianStatus::Ready { .. })
        || snap.vault.guardian_threshold > 0;

    let _ = Card::new()
        .title("On-Chain Safety Vault")
        .show(ui, &theme, |ui| {
            ui.spacing_mut().item_spacing.y = xcr_ui::space::XS;
            widgets::kv(
                ui,
                pal,
                "Total in vault",
                RichText::new(snap.show(snap.total_in_vault())).color(pal.text),
            );
            widgets::kv(
                ui,
                pal,
                "Available to queue",
                RichText::new(snap.show(snap.vault.balance)).color(pal.text),
            );
            let tl_hours = (snap.vault.timelock_ms / 3_600_000).max(1);
            widgets::kv(
                ui,
                pal,
                "Cooling timelock",
                RichText::new(format!("{tl_hours} hours")).color(pal.text),
            );
            let auth_mode = if matches!(snap.guardian.status, GuardianStatus::Ready { .. }) {
                "WOTS+ Guardian key on this phone"
            } else if guardian_ready {
                "Owner hybrid key (Guardian on another device)"
            } else {
                "Owner hybrid signature"
            };
            widgets::kv(
                ui,
                pal,
                "Cancel authority",
                RichText::new(auth_mode).color(pal.text),
            );
            widgets::note(
                ui,
                pal,
                "Enforced on-chain by every node. Withdrawals wait out the cooling window, and you can emergency-cancel any queued withdrawal with zero network fee.",
            );
        });

    if !snap.vault.pending.is_empty() {
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_millis() as u64);
        let _ = Card::new()
            .title("Queued withdrawals")
            .show(ui, &theme, |ui| {
                ui.spacing_mut().item_spacing.y = xcr_ui::space::XS;
                for w in &snap.vault.pending {
                    let left_secs = w.unlock_at_ms.saturating_sub(now_ms) / 1000;
                    let chip = if left_secs == 0 {
                        StatusChip::new(KitTone::Success, Icon::Confirmed, "Unlocked")
                    } else {
                        StatusChip::new(
                            KitTone::Warning,
                            Icon::Pending,
                            format!("Unlocks in {}", hours_minutes(left_secs)),
                        )
                    };
                    let amt_str = snap.show(w.amount);
                    let sub = format!("#{} · to {}", w.id, w.destination.short_hex());
                    let _ = ListRow::new(&amt_str)
                        .subtitle(&sub)
                        .chip(chip)
                        .static_row()
                        .show(ui, &theme);
                    let b = Button::destructive("Emergency cancel")
                        .compact()
                        .blocked(busy.then_some("Please wait…"))
                        .show(ui, &theme);
                    if b.clicked() {
                        ctrl.send(Command::Safety(SafetyCommand::VaultEmergencyCancel {
                            withdrawal_id: w.id,
                        }));
                    }
                    ui.add_space(SPACE_S);
                }
            });
    }

    let _ = Card::new()
        .title("Deposit into Safety Vault")
        .show(ui, &theme, |ui| {
            ui.spacing_mut().item_spacing.y = xcr_ui::space::SM;
            let fee_amt = Amount::from_bits(MIN_BASE_FEE_BITS);
            let max_dep = snap
                .available()
                .checked_sub(fee_amt)
                .unwrap_or(Amount::ZERO);
            let available = format!("Spendable: {}", snap.show(snap.available()));
            let dep = parse_decimal_xcr(st.vault_deposit.trim()).filter(|a| !a.is_zero());
            let over = dep.is_some_and(|a| a.saturating_add(fee_amt) > snap.available());
            let (_, max_clicked) = widgets::amount_full(
                ui,
                pal,
                "Amount",
                &mut st.vault_deposit,
                "XCR",
                &available,
                over.then_some("More than your spendable XCR (after fee)"),
                true,
            );
            if max_clicked {
                st.vault_deposit = plain_xcr(max_dep.bits());
            }
            widgets::label(ui, pal, "Cooling window");
            ui.horizontal_wrapped(|ui| {
                for hrs in VAULT_TIMELOCK_HOURS {
                    let lbl = if hrs == 168 {
                        String::from("7 days")
                    } else {
                        format!("{hrs} hours")
                    };
                    if widgets::chip(ui, pal, &lbl, st.vault_timelock_hours == hrs).clicked() {
                        st.vault_timelock_hours = hrs;
                    }
                }
            });
            let dep = parse_decimal_xcr(st.vault_deposit.trim()).filter(|a| !a.is_zero());
            let (label, can) = if dep.is_none() {
                ("Enter an amount", false)
            } else if dep.is_some_and(|a| a.saturating_add(fee_amt) > snap.available()) {
                ("Not enough spendable XCR", false)
            } else if busy {
                ("Please wait…", false)
            } else {
                ("Move into Safety Vault", true)
            };
            if widgets::primary(ui, pal, label, can).clicked()
                && let Some(amount) = dep
            {
                let timelock_ms = st
                    .vault_timelock_hours
                    .saturating_mul(3_600_000)
                    .max(DEFAULT_SAFETY_VAULT_TIMELOCK_MS);
                ctrl.send(Command::Safety(SafetyCommand::VaultDeposit {
                    amount,
                    timelock_ms,
                }));
                st.vault_deposit.clear();
            }
        });

    let _ = Card::new()
        .title("Queue time-locked withdrawal")
        .show(ui, &theme, |ui| {
            ui.spacing_mut().item_spacing.y = xcr_ui::space::SM;
            let in_vault = format!("In vault: {}", snap.show(snap.vault.balance));
            let wd = parse_decimal_xcr(st.vault_withdraw.trim()).filter(|a| !a.is_zero());
            let over = wd.is_some_and(|a| a > snap.vault.balance);
            let (_, max_clicked) = widgets::amount_full(
                ui,
                pal,
                "Amount",
                &mut st.vault_withdraw,
                "XCR",
                &in_vault,
                over.then_some("More than is in the Safety Vault"),
                true,
            );
            if max_clicked {
                st.vault_withdraw = plain_xcr(snap.vault.balance.bits());
            }
            if widgets::field_with_action(
                ui,
                pal,
                "Destination Pocket (optional — blank sends to this wallet)",
                &mut st.vault_destination,
                "Leave blank for your own Pocket",
                Some("Paste"),
            )
            .1
            {
                st.paste = Some(PasteField::VaultDestination);
            }
            let wd = parse_decimal_xcr(st.vault_withdraw.trim()).filter(|a| !a.is_zero());
            let (label, can) = if wd.is_none() {
                ("Enter a withdrawal amount", false)
            } else if wd.is_some_and(|a| a > snap.vault.balance) {
                ("More than is in the Safety Vault", false)
            } else if busy {
                ("Please wait…", false)
            } else {
                ("Queue withdrawal", true)
            };
            let b = Button::secondary(label)
                .icon(Icon::Timer)
                .blocked((!can).then_some(label))
                .full_width()
                .show(ui, &theme);
            if b.clicked()
                && let Some(amount) = wd
            {
                ctrl.send(Command::Safety(SafetyCommand::VaultQueueWithdrawal {
                    amount,
                    destination: std::mem::take(&mut st.vault_destination),
                }));
                st.vault_withdraw.clear();
            }
        });
}

// ---------------------------------------------------------------------------------------------
// Heartbeat Legacy Split + 1-Tap Check-In + Executor Card + Finalized Gift Scanner
// ---------------------------------------------------------------------------------------------

fn legacy_split(ui: &mut Ui, pal: &Palette, snap: &Snapshot, ctrl: &Controller, st: &mut State) {
    let theme = widgets::th(ui, pal);
    let busy = snap.busy.is_some();
    let ls = &snap.legacy.status;

    widgets::callout(
        ui,
        pal,
        Tone::Info,
        "Never Inform While Alive. Beneficiaries cannot detect or view your Legacy Split plan while you are alive. Stealth recipients receive quantum-encrypted 512-byte personal notes unlocked strictly after finalization.",
    );

    let _ = Card::new()
        .title("Heartbeat & Legacy status")
        .show(ui, &theme, |ui| {
            ui.spacing_mut().item_spacing.y = xcr_ui::space::SM;
            if ls.has_policy {
                let inact_d = ls.inactivity_epochs / EPOCHS_PER_DAY;
                let grace_d = ls.grace_epochs / EPOCHS_PER_DAY;
                widgets::ok_line(
                    ui,
                    pal,
                    &format!(
                        "Active plan · {} blinded recipient(s)",
                        ls.recipient_count
                    ),
                );
                widgets::kv(
                    ui,
                    pal,
                    "Inactivity window",
                    format!("{inact_d} days ({} epochs)", ls.inactivity_epochs),
                );
                widgets::kv(
                    ui,
                    pal,
                    "Live-veto grace",
                    format!("{grace_d} days ({} epochs)", ls.grace_epochs),
                );
                widgets::kv(
                    ui,
                    pal,
                    "Last active epoch",
                    ls.last_active_epoch.to_string(),
                );
                if let Some(fin) = ls.finalized_epoch {
                    widgets::kv(ui, pal, "Finalized epoch", fin.to_string());
                }
            } else if snap.legacy.synced {
                widgets::note(ui, pal, "No Heartbeat Legacy Split plan is set on this network.");
            } else {
                widgets::note(ui, pal, "Connect to a node to check your on-chain Legacy status.");
            }

            if ls.claim_started_epoch.is_some() && ls.finalized_epoch.is_none() {
                let veto = Button::destructive_confirm("Cancel Legacy Claim")
                    .icon(Icon::Security)
                    .blocked(busy.then_some("Please wait…"))
                    .full_width()
                    .show(ui, &theme);
                if veto.clicked() {
                    ctrl.send(Command::Safety(SafetyCommand::CancelLegacyClaim));
                }
            }

            let ping = Button::secondary("Heartbeat Check-In")
                .icon(Icon::Confirmed)
                .blocked(busy.then_some("Please wait…"))
                .full_width()
                .show(ui, &theme);
            if ping.clicked() {
                ctrl.send(Command::Safety(SafetyCommand::HeartbeatPing));
            }
            widgets::note(
                ui,
                pal,
                "Any normal send or Vault deposit refreshes your liveness automatically. Tap Heartbeat Check-In any time for a zero-fee signed check-in.",
            );

            if ls.has_policy && ls.finalized_epoch.is_none() {
                let clr = Button::destructive("Clear Plan")
                    .blocked(busy.then_some("Please wait…"))
                    .full_width()
                    .show(ui, &theme);
                if clr.clicked() {
                    ctrl.send(Command::Safety(SafetyCommand::ClearLegacyPolicy));
                }
            }
        });

    let _ = Card::new()
        .title("Set up Heartbeat Legacy Split")
        .show(ui, &theme, |ui| {
            ui.spacing_mut().item_spacing.y = xcr_ui::space::SM;
            widgets::note(
                ui,
                pal,
                "One beneficiary per line (or separated by ;): <recipient>:<percent>[:<personal note>]. Percentages must add up to 100%. Use a stealth address (xcrstealth2_… or @handle) to attach a private 512-byte note.",
            );
            pal.well().show(ui, |ui| {
                ui.add(
                    egui::TextEdit::multiline(&mut st.legacy_specs)
                        .frame(false)
                        .font(xcr_ui::mono(13.5))
                        .desired_rows(4)
                        .desired_width(f32::INFINITY)
                        .hint_text(
                            "xcrstealth2_…:60:All my love forever\nxcrstealth2_…:40:Build the workshop",
                        ),
                );
            });
            ui.horizontal(|ui| {
                if widgets::pill_icon(ui, pal, Icon::Copy, "Paste").clicked() {
                    st.paste = Some(PasteField::LegacySpecs);
                }
                if !st.legacy_specs.is_empty() && widgets::pill(ui, pal, "Clear").clicked() {
                    st.legacy_specs.clear();
                }
            });

            let parsed_specs = if st.legacy_specs.trim().is_empty() {
                None
            } else {
                Some(parse_legacy_recipient_specs(&st.legacy_specs))
            };
            if let Some(res) = &parsed_specs {
                match res {
                    Ok(specs) => widgets::ok_line(
                        ui,
                        pal,
                        &format!("{} recipient(s) · 100.00% allocated", specs.len()),
                    ),
                    Err(err) => widgets::error(ui, pal, err),
                }
            }

            widgets::label(ui, pal, "Inactivity window before grace starts");
            ui.horizontal_wrapped(|ui| {
                for d in INACTIVITY_DAY_CHOICES {
                    let lbl = match d {
                        365 => String::from("1 year (365d)"),
                        730 => String::from("2 years (730d)"),
                        _ => format!("{d} days"),
                    };
                    if widgets::chip(ui, pal, &lbl, st.legacy_inactivity_days == d).clicked() {
                        st.legacy_inactivity_days = d;
                    }
                }
            });

            widgets::label(ui, pal, "Live-veto grace period");
            ui.horizontal_wrapped(|ui| {
                for d in GRACE_DAY_CHOICES {
                    if widgets::chip(ui, pal, &format!("{d} days"), st.legacy_grace_days == d)
                        .clicked()
                    {
                        st.legacy_grace_days = d;
                    }
                }
            });

            let fee_amt = Amount::from_bits(MIN_BASE_FEE_BITS);
            let specs_ok = matches!(parsed_specs, Some(Ok(_)));
            let has_fee = snap.available() >= fee_amt;
            let (label, can) = if !specs_ok {
                ("Enter recipients adding up to 100%", false)
            } else if !has_fee {
                ("Need a small XCR balance for network fee", false)
            } else if busy {
                ("Please wait…", false)
            } else {
                ("Save Legacy Split Plan", true)
            };
            if widgets::primary(ui, pal, label, can).clicked() {
                ctrl.send(Command::Safety(SafetyCommand::SaveLegacyPolicy {
                    recipients_spec: st.legacy_specs.clone(),
                    inactivity_days: st.legacy_inactivity_days,
                    grace_days: st.legacy_grace_days,
                }));
            }
        });

    let _ = Card::new()
        .title("Shielded-pool Executor Card")
        .show(ui, &theme, |ui| {
            ui.spacing_mut().item_spacing.y = xcr_ui::space::SM;
            widgets::note(
                ui,
                pal,
                "Exports an xcrlegacy1_… sweep key with zero spend power. After a Legacy Split finalizes, an executor can sweep private shielded-pool notes strictly into your on-chain beneficiary percentages.",
            );
            match &snap.legacy.executor_card {
                None => {
                    if Button::secondary("Export Executor Card")
                        .icon(Icon::Phrase)
                        .full_width()
                        .show(ui, &theme)
                        .clicked()
                    {
                        ctrl.send(Command::Safety(SafetyCommand::ExportExecutorCard));
                    }
                }
                Some((owner, uri)) => {
                    widgets::kv(
                        ui,
                        pal,
                        "Owner Pocket",
                        RichText::new(owner.short_hex()).monospace().color(pal.text),
                    );
                    let preview: String = uri.chars().take(44).collect();
                    ui.label(
                        RichText::new(format!("{preview}…"))
                            .size(CAPTION)
                            .monospace()
                            .color(pal.warning),
                    );
                    ui.horizontal_wrapped(|ui| {
                        if widgets::pill_icon(ui, pal, Icon::Copy, "Copy Executor Card").clicked() {
                            ui.ctx().copy_text(uri.clone());
                        }
                        let qr_label = if st.show_executor_qr {
                            "Hide QR"
                        } else {
                            "Show QR"
                        };
                        if widgets::pill(ui, pal, qr_label).clicked() {
                            st.show_executor_qr = !st.show_executor_qr;
                        }
                        if widgets::pill(ui, pal, "Hide").clicked() {
                            st.show_executor_qr = false;
                            ctrl.send(Command::Safety(SafetyCommand::DismissExecutorCard));
                        }
                    });
                    if st.show_executor_qr {
                        let code = QrCode::encode_str(uri).ok();
                        widgets::qr(ui, code.as_ref(), 200.0, pal.border);
                    }
                }
            }
        });

    let _ = Card::new()
        .title("Finalized Legacy gifts")
        .show(ui, &theme, |ui| {
            ui.spacing_mut().item_spacing.y = xcr_ui::space::SM;
            widgets::note(
                ui,
                pal,
                "Checks strictly finalized estates on-chain, decrypts any 512-byte personal note addressed to your stealth key, and claims unclaimed stealth shares into your Pocket.",
            );
            let scan_btn = Button::secondary("Check Finalized Legacy Gifts")
                .icon(Icon::Refresh)
                .blocked(busy.then_some("Please wait…"))
                .full_width()
                .show(ui, &theme);
            if scan_btn.clicked() {
                ctrl.send(Command::Safety(SafetyCommand::CheckFinalizedLegacyGifts));
            }
            if snap.legacy.scanned && snap.legacy.finalized_gifts.is_empty() {
                widgets::note(ui, pal, "No finalized Legacy gifts found for this wallet.");
            }
            for gift in &snap.legacy.finalized_gifts {
                if gift.finalized_epoch == 0 {
                    continue;
                }
                widgets::row_divider(ui, pal, 0.0);
                let share_str = format!("{}.{:02}%", gift.share_bps / 100, gift.share_bps % 100);
                widgets::kv(
                    ui,
                    pal,
                    &format!("From {}", gift.deceased_owner.short_hex()),
                    format!("{share_str} · epoch {}", gift.finalized_epoch),
                );
                if gift.claimed && !gift.claimed_amount.is_zero() {
                    widgets::ok_line(
                        ui,
                        pal,
                        &format!("Claimed {}", snap.show(gift.claimed_amount)),
                    );
                }
                if !gift.personal_note.is_empty() {
                    pal.well().show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.label(
                            RichText::new("Personal message")
                                .size(CAPTION)
                                .color(pal.text_muted),
                        );
                        ui.add(
                            egui::Label::new(
                                RichText::new(&gift.personal_note)
                                    .size(BODY)
                                    .color(pal.text),
                            )
                            .wrap(),
                        );
                    });
                }
            }
        });
}

// ---------------------------------------------------------------------------------------------
// Shamir k-of-n Guardian Share Backup (`split_secret_shamir` / `combine_secret_shamir`)
// ---------------------------------------------------------------------------------------------

fn shamir_backup(ui: &mut Ui, pal: &Palette, snap: &Snapshot, ctrl: &Controller, st: &mut State) {
    let theme = widgets::th(ui, pal);
    widgets::callout(
        ui,
        pal,
        Tone::Info,
        "Split your wallet's master secret into N Guardian Shares so any K shares reconstruct 100% of your wallet, while K - 1 or fewer shares reveal strictly zero bits of information.",
    );

    let _ = Card::new()
        .title("Create k-of-n Guardian Shares")
        .show(ui, &theme, |ui| {
            ui.spacing_mut().item_spacing.y = xcr_ui::space::SM;
            widgets::label(ui, pal, "Presets");
            ui.horizontal_wrapped(|ui| {
                for (k, n, lbl) in [(2u8, 3u8, "2 of 3"), (3, 5, "3 of 5"), (4, 7, "4 of 7")] {
                    let active = st.shamir_threshold == k && st.shamir_total == n;
                    if widgets::chip(ui, pal, lbl, active).clicked() {
                        st.shamir_threshold = k;
                        st.shamir_total = n;
                    }
                }
            });

            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(format!("Threshold (K): {}", st.shamir_threshold))
                        .size(SUBHEAD)
                        .color(pal.text),
                );
                if widgets::pill(ui, pal, "-").clicked() && st.shamir_threshold > 2 {
                    st.shamir_threshold -= 1;
                }
                if widgets::pill(ui, pal, "+").clicked() && st.shamir_threshold < 16 {
                    st.shamir_threshold += 1;
                    if st.shamir_total < st.shamir_threshold {
                        st.shamir_total = st.shamir_threshold;
                    }
                }
            });
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(format!("Total shares (N): {}", st.shamir_total))
                        .size(SUBHEAD)
                        .color(pal.text),
                );
                if widgets::pill(ui, pal, "-").clicked() && st.shamir_total > st.shamir_threshold {
                    st.shamir_total -= 1;
                }
                if widgets::pill(ui, pal, "+").clicked() && st.shamir_total < 16 {
                    st.shamir_total += 1;
                }
            });

            if widgets::primary(
                ui,
                pal,
                &format!(
                    "Split into {}-of-{} Guardian Shares",
                    st.shamir_threshold, st.shamir_total
                ),
                snap.busy.is_none(),
            )
            .clicked()
            {
                st.shamir_qr_index = None;
                st.shamir_words_index = None;
                ctrl.send(Command::Safety(SafetyCommand::SplitShamirShares {
                    threshold: st.shamir_threshold,
                    total_shares: st.shamir_total,
                }));
            }

            if !snap.shamir.shares.is_empty() {
                let _ = Banner::warning("Store each share with a separate person or vault.")
                    .message("Anyone holding K shares can reconstruct your wallet.")
                    .show(ui, &theme);
                for sh in &snap.shamir.shares {
                    widgets::row_divider(ui, pal, 0.0);
                    let uri = sh.to_uri();
                    widgets::kv(
                        ui,
                        pal,
                        &format!(
                            "Share #{} of {} (any {})",
                            sh.index, sh.total_shares, sh.threshold
                        ),
                        RichText::new(format!("Set {}", hex_encode(&sh.set_id)))
                            .monospace()
                            .color(pal.text),
                    );
                    let head: String = uri.chars().take(42).collect();
                    ui.label(
                        RichText::new(format!("{head}…"))
                            .size(CAPTION)
                            .monospace()
                            .color(pal.warning),
                    );
                    ui.push_id(("shamir_share", sh.index), |ui| {
                        ui.horizontal_wrapped(|ui| {
                            if widgets::pill_icon(ui, pal, Icon::Copy, "Copy share URI").clicked() {
                                ui.ctx().copy_text(uri.clone());
                            }
                            let words_open = st.shamir_words_index == Some(sh.index);
                            if widgets::pill(
                                ui,
                                pal,
                                if words_open {
                                    "Hide 24 words"
                                } else {
                                    "24 words"
                                },
                            )
                            .clicked()
                            {
                                st.shamir_words_index =
                                    if words_open { None } else { Some(sh.index) };
                            }
                            let qr_open = st.shamir_qr_index == Some(sh.index);
                            if widgets::pill(ui, pal, if qr_open { "Hide QR" } else { "QR" })
                                .clicked()
                            {
                                st.shamir_qr_index = if qr_open { None } else { Some(sh.index) };
                            }
                        });
                        if st.shamir_words_index == Some(sh.index) {
                            let share_words = encode_mnemonic_24(&sh.y);
                            word_grid(ui, pal, &share_words);
                        }
                        if st.shamir_qr_index == Some(sh.index) {
                            let qr = sh.to_qr_code().ok();
                            widgets::qr(ui, qr.as_ref(), 200.0, pal.border);
                        }
                    });
                }
                if widgets::secondary(ui, pal, "Hide Guardian Shares").clicked() {
                    st.shamir_qr_index = None;
                    st.shamir_words_index = None;
                    ctrl.send(Command::Safety(SafetyCommand::ClearShamir));
                }
            }
        });

    let _ = Card::new()
        .title("Verify or combine Guardian Shares")
        .show(ui, &theme, |ui| {
            ui.spacing_mut().item_spacing.y = xcr_ui::space::SM;
            widgets::note(
                ui,
                pal,
                "Paste at least K xcrshare1_… Guardian Share URIs (one per line) to verify your backup or reconstruct its 24-word recovery phrase.",
            );
            pal.well().show(ui, |ui| {
                ui.add(
                    egui::TextEdit::multiline(&mut st.shamir_combine_input)
                        .frame(false)
                        .font(xcr_ui::mono(13.0))
                        .desired_rows(3)
                        .desired_width(f32::INFINITY)
                        .hint_text("xcrshare1_2of3_1_…\nxcrshare1_2of3_2_…"),
                );
            });
            ui.horizontal(|ui| {
                if widgets::pill_icon(ui, pal, Icon::Copy, "Paste").clicked() {
                    st.paste = Some(PasteField::ShamirShares);
                }
                if !st.shamir_combine_input.is_empty()
                    && widgets::pill(ui, pal, "Clear").clicked()
                {
                    st.shamir_combine_input.clear();
                    st.shamir_show_recovered_words = false;
                }
            });

            let has_input = !st.shamir_combine_input.trim().is_empty();
            let b = Button::secondary(if has_input {
                "Combine & Verify Shares"
            } else {
                "Paste Guardian Shares above"
            })
            .icon(Icon::Check)
            .blocked((!has_input || snap.busy.is_some()).then_some("Paste Guardian Shares above"))
            .full_width()
            .show(ui, &theme);
            if b.clicked() {
                st.shamir_show_recovered_words = false;
                ctrl.send(Command::Safety(SafetyCommand::CombineShamirShares {
                    raw_shares: st.shamir_combine_input.clone(),
                }));
            }

            if let Some(out) = &snap.shamir.combined {
                if out.matches_current_wallet {
                    widgets::ok_line(
                        ui,
                        pal,
                        &format!(
                            "Verified: reconstructs this wallet ({})",
                            out.recovered_short_address
                        ),
                    );
                } else {
                    widgets::callout(
                        ui,
                        pal,
                        Tone::Warning,
                        &format!(
                            "Valid Guardian Shares, for a different wallet ({}).",
                            out.recovered_short_address
                        ),
                    );
                }
                ui.horizontal_wrapped(|ui| {
                    let toggle_lbl = if st.shamir_show_recovered_words {
                        "Hide reconstructed 24 words"
                    } else {
                        "Show reconstructed 24 words"
                    };
                    if widgets::pill(ui, pal, toggle_lbl).clicked() {
                        st.shamir_show_recovered_words = !st.shamir_show_recovered_words;
                    }
                    if widgets::pill_icon(ui, pal, Icon::Copy, "Copy 24 words").clicked() {
                        ui.ctx().copy_text(out.recovery_words.clone());
                    }
                });
                if st.shamir_show_recovered_words {
                    word_grid(ui, pal, &out.recovery_words);
                }
            }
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
                        format!("{} (confirmed)", c.name)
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

    #[test]
    fn live_veto_banner_shows_on_active_claim_and_unfinalized_gifts_never_surface() {
        use crate::Insets;
        use crate::core::Appearance;
        use crate::core::demo::demo_snapshot;
        use crate::ui::MobileApp;
        use egui_kittest::Harness;
        use egui_kittest::kittest::Queryable;

        let mut snap = demo_snapshot(Appearance::Light);
        snap.legacy.synced = true;
        snap.legacy.status = xcr_net::LegacyOwnerStatusWire {
            owner: snap.address,
            has_policy: true,
            recipient_count: 2,
            inactivity_epochs: 525_600,
            grace_epochs: 43_200,
            last_active_epoch: 100,
            claim_started_epoch: Some(525_700),
            finalized_epoch: None,
            active_epoch: 525_800,
        };
        // Even if a synthetic entry with finalized_epoch == 0 were injected, UI skips it, while a
        // finalized entry (`finalized_epoch > 0`) renders its personal message:
        snap.legacy.finalized_gifts = vec![
            xcr_cli::vault_and_legacy_cli::DiscoveredFinalizedLegacy {
                deceased_owner: xcr_types::Address::from_bytes([0xAA; 32]),
                finalized_epoch: 0,
                one_time_address: xcr_types::Address::from_bytes([0xBB; 32]),
                share_bps: 5_000,
                personal_note: "UNFINALIZED_MUST_NOT_SHOW".into(),
                claimed_amount: Amount::ZERO,
                claimed: false,
            },
            xcr_cli::vault_and_legacy_cli::DiscoveredFinalizedLegacy {
                deceased_owner: xcr_types::Address::from_bytes([0xCC; 32]),
                finalized_epoch: 48_000,
                one_time_address: xcr_types::Address::from_bytes([0xDD; 32]),
                share_bps: 5_000,
                personal_note: "Always proud of you".into(),
                claimed_amount: Amount::from_credits(12).unwrap(),
                claimed: true,
            },
        ];

        let ctx = egui::Context::default();
        let mut app = MobileApp::new(&ctx, Controller::offline(snap));
        app.open_safeguards(Section::Legacy);
        let mut h = Harness::builder()
            .with_size(egui::vec2(393.0, 2600.0))
            .build_state(
                |ctx, app: &mut MobileApp| app.ui(ctx, Insets::default(), false),
                app,
            );
        h.run();

        assert!(
            h.query_all_by_label("Cancel Legacy Claim").next().is_some(),
            "1-tap Cancel Legacy Claim button missing"
        );
        assert!(
            h.query_by_label("Heartbeat Check-In").is_some(),
            "1-tap Heartbeat Check-In button missing"
        );
        assert!(
            h.query_by_label("Always proud of you").is_some(),
            "finalized 512-byte personal note did not render"
        );
        assert!(
            h.query_by_label("UNFINALIZED_MUST_NOT_SHOW").is_none(),
            "unfinalized legacy gift must never render"
        );
    }
}
