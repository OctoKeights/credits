//! The Safeguards tab: payment alerts, contacts with check words (look-alike address
//! protection), envelopes with monthly limits, and the duress PIN.
//!
//! The wallet logic is shared with Credits Mobile (`xcr_cli::wallet_safety`,
//! `xcr_cli::duress_pin`). This module draws the cards, adds the recipient check and envelope to
//! the send review, and runs the backend side, including the *decoy session*: while the duress
//! PIN's wallet is open, everything the app would write to its data folder goes to a throwaway
//! folder instead ([`data_dir`]), so the folder never shows a second wallet.

use std::path::{Path, PathBuf};
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex};

use eframe::egui::{self, RichText};
use xcr_cli::duress_pin::{DecoyScratch, remove_duress_pin, set_duress_pin};
use xcr_cli::wallet_safety::{
    self, SafetyAction, SafetyView, envelope_rows, notebook_path, review_notes, unassigned_spends,
};
use xcr_sdk::{
    LimitStatus, MIN_DURESS_PIN_LEN, RecipientCheck, SlotRole, WalletNotebook, check_recipient,
    check_words, check_words_match, decode_mnemonic_24, open_paired_wallet, parse_decimal_xcr,
    utc_date_string,
};
use xcr_types::Amount;

use crate::backend::{
    ActiveNetworkMode, SharedUiState, UiSnapshot, UserCommand, mutate_state, read_state, set_toast,
};
use crate::kit;
use crate::review::Review;
use crate::theme_qr::{ThemePalette, primary_button};

/// What the Safeguards tab asks the backend to do.
pub enum SafetyCommand {
    Notebook(SafetyAction),
    SetDuressPin {
        password: String,
        pin: String,
        decoy_words: String,
    },
    RemoveDuressPin {
        password: String,
    },
}

// ---------------------------------------------------------------------------------------------
// Decoy session
// ---------------------------------------------------------------------------------------------

/// The open decoy session: its throwaway folder and the real data folder it stands in for.
static DECOY: Mutex<Option<(DecoyScratch, PathBuf)>> = Mutex::new(None);

/// Where wallet data goes: the app's folder, or the decoy session's throwaway folder.
pub(crate) fn data_dir(app_dir: &Path) -> PathBuf {
    match DECOY.lock().unwrap().as_ref() {
        Some((scratch, real)) if real == app_dir => scratch.path().to_path_buf(),
        _ => app_dir.to_path_buf(),
    }
}

/// The app's own folder, even when `dir` is a decoy session's throwaway folder. For things that
/// aren't wallet data: the background node and updates.
pub(crate) fn real_dir(dir: &Path) -> PathBuf {
    match DECOY.lock().unwrap().as_ref() {
        Some((scratch, real)) if scratch.path() == dir => real.clone(),
        _ => dir.to_path_buf(),
    }
}

/// `true` while the duress PIN's wallet is open.
pub(crate) fn decoy_open() -> bool {
    DECOY.lock().unwrap().is_some()
}

/// Called after an unlock with what opened. Starts a decoy session for the decoy, and loads the
/// wallet's notebook into the snapshot either way.
pub(crate) fn begin_session(app_dir: &Path, st: &mut UiSnapshot, seed: &[u8; 32], role: SlotRole) {
    if role.is_decoy() {
        if let Ok(scratch) = DecoyScratch::create() {
            *DECOY.lock().unwrap() = Some((scratch, app_dir.to_path_buf()));
        }
    } else {
        *DECOY.lock().unwrap() = None;
    }
    let path = notebook_path(&data_dir(app_dir), st.pocket_address);
    st.safety = SafetyView {
        notebook: WalletNotebook::load(&path, seed),
        duress_on: role == SlotRole::Guarded,
        ..SafetyView::default()
    };
}

/// After switching network: the notebook of the wallet's address there (keys and addresses are
/// per network). The rest of the session stays as it is.
pub(crate) fn reload_notebook(app_dir: &Path, st: &mut UiSnapshot, seed: &[u8; 32]) {
    let path = notebook_path(&data_dir(app_dir), st.pocket_address);
    st.safety.notebook = WalletNotebook::load(&path, seed);
}

/// Called on lock. Ends a decoy session (deleting its folder) and returns `true` if one was
/// open, so the backend can put the real wallet's view back.
pub(crate) fn end_session(st: &mut UiSnapshot) -> bool {
    st.safety = SafetyView::default();
    DECOY.lock().unwrap().take().is_some()
}

fn save_notebook(app_dir: &Path, st: &UiSnapshot, seed: &[u8; 32]) {
    let path = notebook_path(&data_dir(app_dir), st.pocket_address);
    let _ = st.safety.notebook.save(&path, seed);
}

fn mainnet(st: &UiSnapshot) -> bool {
    st.active_mode == ActiveNetworkMode::MainnetLiveOrStandby
}

/// After a send went through: remember the recipient, fill the envelope, raise alerts.
pub(crate) fn after_send(
    app_dir: &Path,
    state: &SharedUiState,
    seed: &[u8; 32],
    to: &str,
    amount: Amount,
) {
    mutate_state(state, |st| {
        let main = mainnet(st);
        if wallet_safety::after_send(&mut st.safety, to, amount, main) {
            save_notebook(app_dir, st, seed);
        }
    });
}

/// After the history noticed a balance change, or a private payment came in.
pub(crate) fn after_balance_change(state: &SharedUiState, kind: &str, amount: Amount) {
    mutate_state(state, |st| {
        if let Some(text) = wallet_safety::after_balance_change(&mut st.safety, kind, amount) {
            set_toast(st, text, true);
        }
    });
}

/// Runs a Safeguards command on the backend thread.
pub(crate) fn handle(
    cmd: SafetyCommand,
    app_dir: &Path,
    wallet_file: &Path,
    state: &SharedUiState,
    unlocked_seed: &Arc<Mutex<Option<crate::backend::UnlockedSeed>>>,
) {
    let Some(seed) = unlocked_seed
        .lock()
        .unwrap()
        .as_ref()
        .map(|z| *z.as_bytes())
    else {
        mutate_state(state, |st| {
            set_toast(st, "Unlock your wallet first.", false)
        });
        return;
    };
    match cmd {
        SafetyCommand::Notebook(action) => {
            let mut view = read_state(state).safety.clone();
            let res = wallet_safety::apply(action, &mut view);
            mutate_state(state, |st| {
                st.safety = view;
                match res {
                    Ok(true) => save_notebook(app_dir, st, &seed),
                    Ok(false) => {}
                    Err(e) => set_toast(st, e, false),
                }
            });
        }
        SafetyCommand::SetDuressPin {
            password,
            pin,
            decoy_words,
        } => {
            let words = Some(decoy_words.as_str()).filter(|w| !w.trim().is_empty());
            let res = if decoy_open() {
                // The decoy can't hold a second decoy: it looks the same, but lasts only until
                // it locks (see docs/GETTING_STARTED.md, "Duress PIN").
                pretend_duress(wallet_file, &password, &pin, words)
            } else {
                set_duress_pin(wallet_file, &password, &pin, words)
            };
            mutate_state(state, |st| match res {
                Ok(decoy) => {
                    st.safety.duress_on = true;
                    st.safety.show_new_decoy(&decoy, st.active_mode.network());
                    set_toast(st, "Duress PIN is on.", true);
                }
                Err(e) => set_toast(st, e, false),
            });
        }
        SafetyCommand::RemoveDuressPin { password } => {
            let res = if decoy_open() {
                check_password(wallet_file, &password)
            } else {
                remove_duress_pin(wallet_file, &password)
            };
            mutate_state(state, |st| match res {
                Ok(()) => {
                    st.safety.duress_on = false;
                    st.safety.new_decoy = None;
                    set_toast(st, "Duress PIN is off.", true);
                }
                Err(e) => set_toast(st, e, false),
            });
        }
    }
}

fn check_password(wallet_file: &Path, password: &str) -> Result<(), String> {
    let raw = std::fs::read(wallet_file).map_err(|_| "No wallet on this device.".to_owned())?;
    open_paired_wallet(&raw, password)
        .map(|_| ())
        .map_err(|_| xcr_sdk::DuressError::WrongPassword.to_string())
}

/// What setting a duress PIN does inside the decoy: the same checks and the same result on
/// screen, but nothing is written, so the real wallet's slot is never touched.
fn pretend_duress(
    wallet_file: &Path,
    password: &str,
    pin: &str,
    words: Option<&str>,
) -> Result<[u8; 32], String> {
    check_password(wallet_file, password)?;
    if pin.chars().count() < MIN_DURESS_PIN_LEN {
        return Err(xcr_sdk::DuressError::PinTooShort.to_string());
    }
    if pin == password {
        return Err(xcr_sdk::DuressError::PinIsPassword.to_string());
    }
    match words {
        Some(w) => decode_mnemonic_24(w).map_err(|e| format!("Decoy recovery words: {e}")),
        None => Ok(xcr_sdk::new_master_seed()),
    }
}

// ---------------------------------------------------------------------------------------------
// Send screen and review
// ---------------------------------------------------------------------------------------------

fn send(cmd_tx: &Sender<UserCommand>, a: SafetyAction) {
    let _ = cmd_tx.send(UserCommand::Safety(SafetyCommand::Notebook(a)));
}

/// Under the send form: pay a contact, choose an envelope, and see at once whether the
/// recipient is known, new or a look-alike.
pub fn send_extras(
    ui: &mut egui::Ui,
    snap: &UiSnapshot,
    pal: &ThemePalette,
    cmd_tx: &Sender<UserCommand>,
    send_to: &mut String,
) {
    let nb = &snap.safety.notebook;
    ui.horizontal_wrapped(|ui| {
        if !nb.contacts.is_empty() {
            egui::ComboBox::from_id_salt("send_contact")
                .selected_text("Pay a contact…")
                .show_ui(ui, |ui| {
                    for c in &nb.contacts {
                        let label = if c.confirmed {
                            format!("{} ", c.name)
                        } else {
                            c.name.clone()
                        };
                        if ui.selectable_label(false, label).clicked() {
                            *send_to = c.address.clone();
                        }
                    }
                });
        }
        if !nb.envelopes.is_empty() {
            let current = snap.safety.send_envelope.clone();
            let mut chosen = current.clone();
            egui::ComboBox::from_id_salt("send_envelope")
                .selected_text(match &current {
                    Some(e) => format!("Envelope: {e}"),
                    None => "No envelope".to_owned(),
                })
                .show_ui(ui, |ui| {
                    ui.selectable_value(&mut chosen, None, "No envelope");
                    for e in &nb.envelopes {
                        ui.selectable_value(&mut chosen, Some(e.name.clone()), &e.name);
                    }
                });
            if chosen != current {
                send(cmd_tx, SafetyAction::ChooseEnvelope(chosen));
            }
        }
    });
    if xcr_sdk::parse_recipient(send_to).is_ok() {
        let (text, color) = match check_recipient(send_to, &nb.known_recipients()) {
            RecipientCheck::Known(k) => (
                match (k.name, k.confirmed) {
                    (Some(n), true) => format!("{n}, confirmed with check words"),
                    (Some(n), false) => format!("Contact: {n}"),
                    (None, _) => "You've paid this address before".to_owned(),
                },
                pal.green,
            ),
            RecipientCheck::New => (
                "New recipient: check the whole address with them before sending.".to_owned(),
                pal.muted,
            ),
            RecipientCheck::LookAlike { like, .. } => (
                format!(
                    "Looks like {} but isn't the same address.",
                    like.name
                        .map_or_else(|| "an address you've paid".to_owned(), |n| format!("{n}'s"))
                ),
                pal.red,
            ),
        };
        ui.label(RichText::new(text).small().color(color));
    }
}

/// Adds the recipient check and the envelope to a send's review. A look-alike recipient puts
/// its warning first and renames the button.
pub fn annotate_review(mut r: Review, snap: &UiSnapshot, to: &str, amount: Amount) -> Review {
    let notes = review_notes(&snap.safety, to, amount, mainnet(snap));
    for (k, v) in notes.lines {
        r = r.line(k, v);
    }
    for w in notes.warnings.into_iter().rev() {
        r = r.warn_first(w);
    }
    if notes.look_alike {
        r = r.confirm_label("Send anyway");
    }
    r
}

// ---------------------------------------------------------------------------------------------
// The Safeguards tab
// ---------------------------------------------------------------------------------------------

/// Input boxes on the Safeguards tab.
#[derive(Default)]
pub struct SafetyUi {
    contact_name: String,
    contact_address: String,
    /// The address the check words are for, and which of my addresses I gave them.
    check_their: String,
    check_mine: usize,
    check_typed: String,
    env_name: String,
    env_limit: String,
    duress_password: String,
    duress_pin: String,
    duress_pin_again: String,
    duress_words: String,
    duress_off_password: String,
}

/// Draws the tab.
pub fn render(
    ui: &mut egui::Ui,
    snap: &UiSnapshot,
    pal: &ThemePalette,
    st: &mut SafetyUi,
    cmd_tx: &Sender<UserCommand>,
) {
    if !snap.initialized || snap.locked {
        return;
    }
    alerts_card(ui, snap, pal, cmd_tx);
    contacts_card(ui, snap, pal, st, cmd_tx);
    check_words_card(ui, snap, pal, st, cmd_tx);
    envelopes_card(ui, snap, pal, st, cmd_tx);
    duress_card(ui, snap, pal, st, cmd_tx);
}

fn alerts_card(
    ui: &mut egui::Ui,
    snap: &UiSnapshot,
    pal: &ThemePalette,
    cmd_tx: &Sender<UserCommand>,
) {
    let v = &snap.safety;
    if v.unseen > 0 {
        send(cmd_tx, SafetyAction::MarkAlertsSeen);
    }
    kit::card(ui, &kit::theme(pal), "Alerts", |ui| {
        kit::para(
            ui,
            &kit::theme(pal),
            "Money in and out of this wallet while the app is open, and envelopes nearing their limits.",
        );
        ui.add_space(xcr_ui::space::XS);
        let mut a = v.notebook.alerts;
        ui.horizontal_wrapped(|ui| {
            ui.checkbox(&mut a.incoming, "Money in");
            ui.checkbox(&mut a.outgoing, "Money out");
            ui.checkbox(&mut a.limits, "Envelope limits");
        });
        if a != v.notebook.alerts {
            send(cmd_tx, SafetyAction::SetAlerts(a));
        }
        if v.alerts.is_empty() {
            ui.label(RichText::new("No alerts yet.").color(pal.muted));
        } else {
            for line in v.alerts.iter().take(12) {
                ui.label(RichText::new(line).color(pal.text));
            }
            if ui.small_button("Clear").clicked() {
                send(cmd_tx, SafetyAction::ClearAlerts);
            }
        }
    });
}

fn contacts_card(
    ui: &mut egui::Ui,
    snap: &UiSnapshot,
    pal: &ThemePalette,
    st: &mut SafetyUi,
    cmd_tx: &Sender<UserCommand>,
) {
    kit::card(ui, &kit::theme(pal), "Contacts", |ui| {
        kit::para(
            ui,
            &kit::theme(pal),
            "Scammers plant addresses that start and end like ones you know. The send review \
             warns about a new recipient, and loudly about a look-alike of a contact or anyone \
             you've paid.",
        );
        ui.add_space(xcr_ui::space::XS);
        for c in &snap.safety.notebook.contacts {
            ui.horizontal(|ui| {
                ui.label(RichText::new(&c.name).strong());
                ui.label(RichText::new(&c.address).monospace().color(pal.muted));
                if c.confirmed {
                    ui.label(RichText::new("confirmed").small().color(pal.green));
                } else if ui.small_button("Check words").clicked() {
                    st.check_their = c.address.clone();
                }
                if ui.small_button("Remove").clicked() {
                    send(cmd_tx, SafetyAction::RemoveContact(c.address.clone()));
                }
            });
        }
        ui.add_space(4.0);
        ui.horizontal(|ui| {
            ui.add(
                egui::TextEdit::singleline(&mut st.contact_name)
                    .hint_text("Name")
                    .desired_width(120.0),
            );
            ui.add(
                egui::TextEdit::singleline(&mut st.contact_address)
                    .hint_text("@handle, xcr1_… or private address")
                    .desired_width(260.0),
            );
            let ok = !st.contact_name.trim().is_empty()
                && xcr_sdk::parse_recipient(&st.contact_address).is_ok();
            if ui.add_enabled(ok, egui::Button::new("Add")).clicked() {
                send(
                    cmd_tx,
                    SafetyAction::AddContact {
                        name: std::mem::take(&mut st.contact_name),
                        address: std::mem::take(&mut st.contact_address),
                    },
                );
            }
        });
    });
}

/// The addresses this wallet can give out, for the check words.
fn my_addresses(snap: &UiSnapshot) -> Vec<(&'static str, String)> {
    let mut v = vec![("My address", snap.short_address.clone())];
    if !snap.claimed_handle.is_empty() {
        v.push(("My handle", snap.claimed_handle.clone()));
    }
    if !snap.stealth_uri.is_empty() {
        v.push(("My private address", snap.stealth_uri.clone()));
    }
    v
}

fn check_words_card(
    ui: &mut egui::Ui,
    snap: &UiSnapshot,
    pal: &ThemePalette,
    st: &mut SafetyUi,
    cmd_tx: &Sender<UserCommand>,
) {
    kit::card(ui, &kit::theme(pal), "Check words", |ui| {
        kit::para(
            ui,
            &kit::theme(pal),
            "Confirm each other's address without reading it out. You both enter your own address \
             and the other's; if both are right, you both see the same four words. Read them \
             aloud or compare screens.",
        );
        ui.add_space(xcr_ui::space::XS);
        let mine = my_addresses(snap);
        st.check_mine = st.check_mine.min(mine.len() - 1);
        egui::ComboBox::from_id_salt("check_mine")
            .selected_text(mine[st.check_mine].0)
            .show_ui(ui, |ui| {
                for (i, (label, _)) in mine.iter().enumerate() {
                    ui.selectable_value(&mut st.check_mine, i, *label);
                }
            });
        ui.add(
            egui::TextEdit::singleline(&mut st.check_their)
                .hint_text("Their address, exactly as they gave it")
                .desired_width(ui.available_width() - 16.0),
        );
        if xcr_sdk::parse_recipient(&st.check_their).is_ok() {
            let words = check_words(&mine[st.check_mine].1, &st.check_their);
            ui.add_space(4.0);
            pal.well_frame(10, 8).show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.vertical_centered(|ui| {
                    ui.label(RichText::new(&words).size(22.0).strong().color(pal.text));
                });
            });
            ui.horizontal(|ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut st.check_typed)
                        .hint_text("Or type the words they read out")
                        .desired_width(260.0),
                );
                if !st.check_typed.trim().is_empty() {
                    if check_words_match(&words, &st.check_typed) {
                        ui.label(RichText::new("Same words").color(pal.green));
                    } else {
                        ui.label(
                            RichText::new("Different words: don't pay this address").color(pal.red),
                        );
                    }
                }
            });
            let canon = xcr_sdk::canonical_address(&st.check_their);
            let is_contact = snap
                .safety
                .notebook
                .contacts
                .iter()
                .any(|c| c.address == canon);
            if is_contact {
                if ui.button("The words match: mark confirmed").clicked() {
                    send(cmd_tx, SafetyAction::ConfirmContact(canon));
                    st.check_typed.clear();
                }
            } else {
                ui.label(
                    RichText::new("Save this address as a contact to mark it confirmed.")
                        .small()
                        .color(pal.muted),
                );
            }
        }
    });
}

fn envelopes_card(
    ui: &mut egui::Ui,
    snap: &UiSnapshot,
    pal: &ThemePalette,
    st: &mut SafetyUi,
    cmd_tx: &Sender<UserCommand>,
) {
    let main = mainnet(snap);
    kit::card(ui, &kit::theme(pal), "Envelopes", |ui| {
        kit::para(
            ui,
            &kit::theme(pal),
            "Budget categories for what you send. Pick one on the Send form, or sort this month's \
             sends below. A limit warns you before a send would take an envelope near or over it. \
             Kept on this computer, encrypted with your wallet.",
        );
        ui.add_space(xcr_ui::space::XS);
        for (name, spent, limit, status) in envelope_rows(&snap.safety, main) {
            ui.horizontal(|ui| {
                ui.label(RichText::new(&name).strong());
                let text = match limit {
                    Some(l) => format!(
                        "{} of {} this month",
                        snap.display_amount(spent),
                        snap.display_amount(l)
                    ),
                    None => format!("{} this month", snap.display_amount(spent)),
                };
                ui.label(RichText::new(text).color(pal.muted));
                if ui.small_button("Remove").clicked() {
                    send(cmd_tx, SafetyAction::RemoveEnvelope(name.clone()));
                }
            });
            if let Some(l) = limit {
                let frac = (spent.bits() as f32 / l.bits().max(1) as f32).min(1.0);
                let color = match status {
                    LimitStatus::Over { .. } | LimitStatus::Reached => pal.red,
                    LimitStatus::Near { .. } => pal.gold,
                    _ => pal.progress_green,
                };
                ui.add(egui::ProgressBar::new(frac).fill(color).desired_height(6.0));
                if let Some(w) = status.warning(&name, limit) {
                    ui.label(RichText::new(w.to_string()).small().color(color));
                }
            }
        }
        ui.horizontal(|ui| {
            ui.add(
                egui::TextEdit::singleline(&mut st.env_name)
                    .hint_text("Envelope, e.g. Food")
                    .desired_width(150.0),
            );
            ui.add(
                egui::TextEdit::singleline(&mut st.env_limit)
                    .hint_text("Monthly limit (optional)")
                    .desired_width(150.0),
            );
            let limit = parse_decimal_xcr(st.env_limit.trim());
            let ok = !st.env_name.trim().is_empty()
                && (st.env_limit.trim().is_empty() || limit.is_some());
            if ui.add_enabled(ok, egui::Button::new("Add")).clicked() {
                send(
                    cmd_tx,
                    SafetyAction::AddEnvelope {
                        name: std::mem::take(&mut st.env_name),
                        limit,
                    },
                );
                st.env_limit.clear();
            }
        });
        let open = unassigned_spends(&snap.safety, main);
        if !open.is_empty() && !snap.safety.notebook.envelopes.is_empty() {
            ui.add_space(6.0);
            ui.label(RichText::new("This month's sends without an envelope").strong());
            for (index, s) in open.into_iter().take(15) {
                ui.horizontal(|ui| {
                    ui.label(format!(
                        "{}  {}  to {}",
                        utc_date_string(s.at_unix),
                        snap.display_amount(s.amount),
                        s.to
                    ));
                    egui::ComboBox::from_id_salt(("assign", index))
                        .selected_text("Put in…")
                        .show_ui(ui, |ui| {
                            for e in &snap.safety.notebook.envelopes {
                                if ui.selectable_label(false, &e.name).clicked() {
                                    send(
                                        cmd_tx,
                                        SafetyAction::AssignSpend {
                                            index,
                                            envelope: Some(e.name.clone()),
                                        },
                                    );
                                }
                            }
                        });
                });
            }
        }
    });
}

fn duress_card(
    ui: &mut egui::Ui,
    snap: &UiSnapshot,
    pal: &ThemePalette,
    st: &mut SafetyUi,
    cmd_tx: &Sender<UserCommand>,
) {
    let v = &snap.safety;
    kit::card(ui, &kit::theme(pal), "Duress PIN", |ui| {
        kit::para(
            ui,
            &kit::theme(pal),
            "A second PIN that opens a decoy: a separate, real wallet with a small balance. If \
             someone forces you to unlock, type the duress PIN instead of your password and \
             they see only the decoy. Nothing on screen or in the wallet file shows there's a \
             second wallet.",
        );
        ui.add_space(xcr_ui::space::XS);
        if let Some((addr, words)) = &v.new_decoy {
            pal.well_frame(10, 8).show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.label(
                    RichText::new(
                        "Your decoy wallet. Write its 24 words down somewhere separate from your \
                         real ones, then send it a small amount, and use it now and then, so it \
                         looks lived-in.",
                    )
                    .small()
                    .strong()
                    .color(pal.gold),
                );
                ui.label(RichText::new(format!("Decoy address: {addr}")).monospace());
                ui.label(RichText::new(words).monospace());
                if ui.button("I've written these down").clicked() {
                    send(cmd_tx, SafetyAction::DismissNewDecoy);
                }
            });
        }
        if !snap.encrypted_on_disk {
            ui.label(
                RichText::new("Protect your wallet with a password first: a duress PIN needs one.")
                    .color(pal.muted),
            );
            return;
        }
        if v.duress_on {
            ui.label(RichText::new("Duress PIN is on.").color(pal.green));
            ui.horizontal(|ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut st.duress_off_password)
                        .password(true)
                        .hint_text("Wallet password")
                        .desired_width(200.0),
                );
                if ui
                    .add_enabled(
                        !st.duress_off_password.is_empty(),
                        egui::Button::new("Turn off"),
                    )
                    .clicked()
                {
                    let _ = cmd_tx.send(UserCommand::Safety(SafetyCommand::RemoveDuressPin {
                        password: std::mem::take(&mut st.duress_off_password),
                    }));
                }
            });
            return;
        }
        egui::Grid::new("duress_form")
            .num_columns(2)
            .show(ui, |ui| {
                ui.label("Wallet password");
                ui.add(egui::TextEdit::singleline(&mut st.duress_password).password(true));
                ui.end_row();
                ui.label("Duress PIN");
                ui.add(egui::TextEdit::singleline(&mut st.duress_pin).password(true));
                ui.end_row();
                ui.label("Duress PIN again");
                ui.add(egui::TextEdit::singleline(&mut st.duress_pin_again).password(true));
                ui.end_row();
            });
        ui.collapsing("Use a decoy wallet you already have", |ui| {
            ui.add(
                egui::TextEdit::multiline(&mut st.duress_words)
                    .hint_text("The decoy's 24 recovery words (leave empty to make a new decoy)")
                    .desired_rows(2)
                    .desired_width(ui.available_width() - 16.0),
            );
        });
        let pin_len = st.duress_pin.chars().count();
        let (label, can) = if st.duress_password.is_empty() {
            ("Enter your wallet password".to_owned(), false)
        } else if pin_len < MIN_DURESS_PIN_LEN {
            (
                format!("Use a PIN of at least {MIN_DURESS_PIN_LEN} characters"),
                false,
            )
        } else if st.duress_pin != st.duress_pin_again {
            ("The PINs don't match".to_owned(), false)
        } else if st.duress_pin == st.duress_password {
            ("Use a PIN that isn't your password".to_owned(), false)
        } else {
            ("Turn on duress PIN".to_owned(), true)
        };
        if primary_button(ui, pal, &label, can).clicked() {
            let _ = cmd_tx.send(UserCommand::Safety(SafetyCommand::SetDuressPin {
                password: std::mem::take(&mut st.duress_password),
                pin: std::mem::take(&mut st.duress_pin),
                decoy_words: std::mem::take(&mut st.duress_words),
            }));
            st.duress_pin_again.clear();
        }
        ui.label(
            RichText::new(
                "Limits: someone with a copy of this computer's disk and time to guess can try \
                 PINs offline, so a longer PIN is safer. The decoy keeps no history on this \
                 computer between unlocks. Read \"Duress PIN\" in the Getting Started guide.",
            )
            .small()
            .color(pal.muted),
        );
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_decoy_session_writes_to_its_own_folder_and_cleans_up() {
        let app = std::env::temp_dir().join(format!("xcr-desk-safety-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&app);
        let mut st = UiSnapshot::default();
        begin_session(&app, &mut st, &[5; 32], SlotRole::Decoy);
        assert!(decoy_open());
        let scratch = data_dir(&app);
        assert_ne!(scratch, app);
        assert!(scratch.exists());
        assert_eq!(real_dir(&scratch), app);
        assert!(!st.safety.duress_on, "the decoy shows the PIN as off");
        assert!(end_session(&mut st));
        assert!(!scratch.exists());
        assert_eq!(data_dir(&app), app);

        begin_session(&app, &mut st, &[5; 32], SlotRole::Guarded);
        assert!(!decoy_open());
        assert!(st.safety.duress_on);
        assert!(!end_session(&mut st));
        let _ = std::fs::remove_dir_all(&app);
    }

    #[test]
    fn a_look_alike_review_warns_first_and_renames_the_button() {
        let mut snap = UiSnapshot::default();
        snap.safety
            .notebook
            .add_contact("Maya", "xcr1_9f2c41aa0b7e", 0)
            .unwrap();
        let cmd = UserCommand::LockWallet;
        let r =
            Review::new("You're sending", "Send 5.00 XCR", cmd).warn("Payments can't be undone.");
        let r = annotate_review(
            r,
            &snap,
            "xcr1_9f2000000b7e",
            Amount::from_credits(5).unwrap(),
        );
        assert_eq!(r.confirm_text(), "Send anyway");
        assert!(r.warning_texts()[0].contains("Maya's address"));
        assert_eq!(
            r.warning_texts().last().unwrap(),
            "Payments can't be undone."
        );
    }
}
