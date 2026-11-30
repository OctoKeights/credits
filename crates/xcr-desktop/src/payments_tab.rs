//! "More ways to pay" on the Send & Receive tab: limited keys, covered fees, pre-signed
//! transfers, pay buttons and local-currency invoices.
//!
//! The wallet logic is shared with Credits Mobile (`xcr_cli::payments`). This module draws the
//! cards and runs actions on the backend thread. Anything that moves money or hands out
//! spending power goes through [`review`] first.

use std::path::Path;
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use eframe::egui::{self, RichText};
use xcr_cli::payments::{KeyStatus, PaymentsAction, PaymentsCtx, run};
use xcr_sdk::{ZeroizingSeed, format_utc_minute, parse_decimal_xcr};
use xcr_types::{Address, Amount, MIN_BASE_FEE_BITS};

use crate::backend::{
    ActiveNetworkMode, SharedUiState, UiSnapshot, UserCommand, mutate_state, read_state,
    seed_rpc_endpoint, set_toast,
};
use crate::review::{self, Review};
use crate::theme_qr::{ThemePalette, primary_button};

/// How long a new limited key lasts.
const KEY_DURATIONS: [(&str, u64); 4] = [
    ("1 hour", 3_600),
    ("1 day", 86_400),
    ("7 days", 7 * 86_400),
    ("30 days", 30 * 86_400),
];

/// Input boxes and choices on the payments cards.
pub struct PaymentsUi {
    /// The wallet and network the key list was last loaded for.
    loaded_for: Option<(Address, ActiveNetworkMode)>,
    key_label: String,
    key_limit: String,
    key_recipient: String,
    key_duration: usize,
    cover_link: String,
    cover_amount: String,
    ask_to: String,
    ask_amount: String,
    cover_code: String,
}

impl Default for PaymentsUi {
    fn default() -> Self {
        Self {
            loaded_for: None,
            key_label: String::new(),
            key_limit: String::from("10"),
            key_recipient: String::new(),
            key_duration: 1,
            cover_link: String::new(),
            cover_amount: String::new(),
            ask_to: String::new(),
            ask_amount: String::new(),
            cover_code: String::new(),
        }
    }
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn network_label(mode: ActiveNetworkMode) -> &'static str {
    match mode {
        ActiveNetworkMode::PracticeTestnet => "practice",
        ActiveNetworkMode::MainnetLiveOrStandby => "mainnet",
    }
}

fn send(cmd_tx: &Sender<UserCommand>, action: PaymentsAction) {
    let _ = cmd_tx.send(UserCommand::Payments(action));
}

/// Runs a payments action on the backend thread and shows the outcome.
pub(crate) fn handle(
    action: PaymentsAction,
    app_dir: &Path,
    state: &SharedUiState,
    unlocked_seed: &Arc<Mutex<Option<ZeroizingSeed>>>,
) {
    let seed = unlocked_seed
        .lock()
        .unwrap()
        .as_ref()
        .map(|z| *z.as_bytes());
    let snap = read_state(state);
    let ctx = PaymentsCtx {
        seed,
        node: seed_rpc_endpoint(snap.active_mode),
        dir: app_dir,
        network: network_label(snap.active_mode),
        now_unix: now_unix(),
    };
    // Background refreshes stay quiet when they fail; the list just keeps what it had.
    let quiet = action.is_background();
    let mut view = snap.payments.clone();
    let res = run(action, &ctx, &mut view);
    mutate_state(state, |st| {
        st.payments = view;
        match res {
            Ok(m) if !m.is_empty() => set_toast(st, m, true),
            Err(e) if !quiet => set_toast(st, e, false),
            _ => {}
        }
    });
}

/// Draws the payments cards at the end of the Send & Receive tab.
pub fn render(
    ui: &mut egui::Ui,
    snap: &UiSnapshot,
    pal: &ThemePalette,
    st: &mut PaymentsUi,
    cmd_tx: &Sender<UserCommand>,
) {
    if !snap.initialized || snap.locked {
        return;
    }
    let here = (snap.pocket_address, snap.active_mode);
    if st.loaded_for != Some(here) {
        st.loaded_for = Some(here);
        send(cmd_tx, PaymentsAction::RefreshLimitedKeys);
    }
    ui.add_space(4.0);
    ui.label(
        RichText::new("More ways to pay")
            .size(17.0)
            .strong()
            .color(pal.text),
    );
    limited_keys_card(ui, snap, pal, st, cmd_tx);
    covered_fees_card(ui, snap, pal, st, cmd_tx);
}

fn short(addr: &Address) -> String {
    addr.short_hex()
}

// ---------------------------------------------------------------------------------------------
// Limited keys
// ---------------------------------------------------------------------------------------------

fn limited_keys_card(
    ui: &mut egui::Ui,
    snap: &UiSnapshot,
    pal: &ThemePalette,
    st: &mut PaymentsUi,
    cmd_tx: &Sender<UserCommand>,
) {
    pal.card_frame(16, 8).show(ui, |ui| {
        ui.set_min_width(ui.available_width());
        ui.label(RichText::new("🔑 Limited keys").size(15.0).strong());
        ui.label(
            RichText::new(
                "Give an app or a script its own key with a spending limit, one place it can pay \
                 and an end date. Your wallet's own key never leaves this computer, and you can \
                 revoke a limited key at any time.",
            )
            .small()
            .color(pal.muted),
        );

        if let Some(new) = &snap.payments.new_limited_key {
            ui.add_space(6.0);
            pal.well_frame(10, 8).show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.label(
                    RichText::new(format!(
                        "Copy the \"{}\" key into the app now. It holds the key's secret, so it \
                         isn't shown again or saved anywhere.",
                        new.label
                    ))
                    .small()
                    .strong()
                    .color(pal.gold),
                );
                let head: String = new.uri.chars().take(40).collect();
                ui.label(
                    RichText::new(format!("{head}… ({} characters)", new.uri.len()))
                        .small()
                        .monospace()
                        .color(pal.muted),
                );
                ui.horizontal(|ui| {
                    if ui.button("📋 Copy key").clicked() {
                        ui.ctx().copy_text(new.uri.clone());
                    }
                    if ui.button("Done, it's copied").clicked() {
                        send(cmd_tx, PaymentsAction::DismissNewLimitedKey);
                    }
                });
            });
        }

        ui.add_space(6.0);
        egui::CollapsingHeader::new("Issue a new key")
            .id_salt("issue_limited_key")
            .show(ui, |ui| issue_key_form(ui, snap, pal, st));

        let now = now_unix();
        if !snap.payments.limited_keys.is_empty() {
            ui.add_space(4.0);
            ui.label(RichText::new("Keys you've issued").strong());
        }
        for k in &snap.payments.limited_keys {
            let status = k.status(now);
            pal.well_frame(10, 8).show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.horizontal(|ui| {
                    ui.label(RichText::new(&k.label).strong());
                    let col = match status {
                        KeyStatus::Active => pal.green,
                        KeyStatus::UsedUp => pal.gold,
                        KeyStatus::Expired | KeyStatus::Revoked => pal.muted,
                    };
                    ui.label(RichText::new(status.label()).small().strong().color(col));
                    if matches!(status, KeyStatus::Active | KeyStatus::UsedUp) {
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if ui.button("Revoke").clicked() {
                                review::request(ui.ctx(), revoke_review(snap, k));
                            }
                        });
                    }
                });
                let spent = match k.spent {
                    Some(s) => format!(
                        "Spent {} of {}",
                        snap.display_amount(s),
                        snap.display_amount(k.max_spend)
                    ),
                    None => format!("Limit {}", snap.display_amount(k.max_spend)),
                };
                let pays = k
                    .allowed_recipient
                    .as_ref()
                    .map_or_else(|| String::from("anyone"), short);
                ui.label(
                    RichText::new(format!(
                        "{spent} · Pays {pays} · Ends {}",
                        format_utc_minute(k.expiry_unix)
                    ))
                    .small()
                    .color(pal.muted),
                );
            });
        }
        if !snap.payments.limited_keys.is_empty() && ui.small_button("↻ Refresh").clicked() {
            send(cmd_tx, PaymentsAction::RefreshLimitedKeys);
        }
    });
}

fn issue_key_form(ui: &mut egui::Ui, snap: &UiSnapshot, pal: &ThemePalette, st: &mut PaymentsUi) {
    ui.columns(2, |c| {
        c[0].label("Name");
        c[0].add(
            egui::TextEdit::singleline(&mut st.key_label)
                .hint_text("Arcade app")
                .desired_width(f32::INFINITY),
        );
        c[1].label("Spending limit (XCR)");
        c[1].add(
            egui::TextEdit::singleline(&mut st.key_limit)
                .hint_text("10")
                .desired_width(f32::INFINITY),
        );
    });
    ui.label("Can pay (an @handle or xcr1_ address; leave empty for anyone)");
    ui.add(
        egui::TextEdit::singleline(&mut st.key_recipient)
            .hint_text("@arcade or xcr1_…")
            .desired_width(f32::INFINITY),
    );
    ui.horizontal(|ui| {
        ui.label("Lasts");
        for (i, (label, _)) in KEY_DURATIONS.iter().enumerate() {
            ui.selectable_value(&mut st.key_duration, i, *label);
        }
    });
    let limit = parse_decimal_xcr(st.key_limit.trim()).filter(|a| !a.is_zero());
    let recipient = st.key_recipient.trim();
    let recipient_ok = recipient.is_empty()
        || matches!(
            xcr_sdk::parse_recipient(recipient).map(|p| p.recipient),
            Ok(xcr_sdk::Recipient::Pocket(_) | xcr_sdk::Recipient::Handle(_))
        );
    let (label, can) = if limit.is_none() {
        ("Enter a spending limit", false)
    } else if !recipient_ok {
        ("Use an @handle or xcr1_ address", false)
    } else {
        ("Review key", true)
    };
    ui.add_space(4.0);
    if primary_button(ui, pal, label, can).clicked()
        && let Some(limit) = limit
    {
        let (dur_label, secs) = KEY_DURATIONS[st.key_duration.min(KEY_DURATIONS.len() - 1)];
        let name = if st.key_label.trim().is_empty() {
            String::from("Limited key")
        } else {
            st.key_label.trim().to_owned()
        };
        let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
        let mut r = Review::new(
            "You're issuing a limited key",
            "Issue key",
            UserCommand::Payments(PaymentsAction::IssueLimitedKey {
                label: name.clone(),
                max_spend: limit,
                recipient: recipient.to_owned(),
                valid_for_secs: secs,
            }),
        )
        .hero(format!("Up to {}", snap.display_amount(limit)))
        .line("Name", name)
        .line("Lasts", dur_label)
        .line("Ends", format_utc_minute(now_unix().saturating_add(secs)))
        .line(
            "Fee per payment",
            format!("{} from your balance", fee.format_display()),
        )
        .line("Network", network_label(snap.active_mode));
        r = if recipient.is_empty() {
            r.line("Can pay", "Anyone").warn(
                "With no fixed recipient, whoever holds the key can send up to the limit anywhere.",
            )
        } else {
            r.address("Can pay only", recipient)
        };
        review::request(
            ui.ctx(),
            r.warn(
                "Anyone holding this key can spend up to the limit from your wallet until it ends or you revoke it. Give it only to the app it's for.",
            ),
        );
    }
}

fn revoke_review(snap: &UiSnapshot, k: &xcr_cli::payments::IssuedKey) -> Review {
    Review::new(
        "You're revoking a limited key",
        "Revoke key",
        UserCommand::Payments(PaymentsAction::RevokeLimitedKey {
            session_id: k.session_id,
        }),
    )
    .hero(k.label.clone())
    .line("Still allowed", snap.display_amount(k.remaining()))
    .line("Network fee", "None")
    .warn("The app holding this key can't spend anything more. This can't be undone.")
}

// ---------------------------------------------------------------------------------------------
// Covered fees
// ---------------------------------------------------------------------------------------------

fn covered_fees_card(
    ui: &mut egui::Ui,
    snap: &UiSnapshot,
    pal: &ThemePalette,
    st: &mut PaymentsUi,
    cmd_tx: &Sender<UserCommand>,
) {
    pal.card_frame(16, 8).show(ui, |ui| {
        ui.set_min_width(ui.available_width());
        ui.label(
            RichText::new("🤝 Fee covered by someone else")
                .size(15.0)
                .strong(),
        );
        ui.label(
            RichText::new(
                "A shop or a friend can pay your network fee. You pay exactly the amount; if \
                 nobody covers the fee, nothing is spent.",
            )
            .small()
            .color(pal.muted),
        );
        ui.add_space(4.0);
        egui::CollapsingHeader::new("Pay a shop's link that covers the fee")
            .id_salt("pay_covered_link")
            .show(ui, |ui| pay_covered_link(ui, snap, pal, st));
        egui::CollapsingHeader::new("Ask someone to cover your fee")
            .id_salt("ask_cover")
            .show(ui, |ui| ask_for_cover(ui, snap, pal, st, cmd_tx));
        egui::CollapsingHeader::new("Cover someone's fee")
            .id_salt("cover_someone")
            .show(ui, |ui| cover_someones_fee(ui, snap, pal, st));
    });
}

fn pay_covered_link(ui: &mut egui::Ui, snap: &UiSnapshot, pal: &ThemePalette, st: &mut PaymentsUi) {
    ui.label("Payment link (xcr:… with the shop's cover offer)");
    ui.add(
        egui::TextEdit::singleline(&mut st.cover_link)
            .hint_text("xcr:…?amount=4.95&cover=http://…")
            .desired_width(f32::INFINITY),
    );
    let link = st.cover_link.trim().to_owned();
    let info = (!link.is_empty()).then(|| xcr_cli::payments::read_covered_link(&link));
    if let Some(Err(e)) = &info {
        ui.label(RichText::new(format!("⚠ {e}")).small().color(pal.red));
    }
    let fixed = info
        .as_ref()
        .and_then(|i| i.as_ref().ok())
        .and_then(|i| i.amount);
    if fixed.is_none() {
        ui.label("Amount (XCR)");
        ui.add(
            egui::TextEdit::singleline(&mut st.cover_amount)
                .hint_text("4.95")
                .desired_width(f32::INFINITY),
        );
    }
    let amount = fixed
        .or_else(|| parse_decimal_xcr(st.cover_amount.trim()))
        .filter(|a| !a.is_zero());
    let (label, can) = match (&info, amount) {
        (None, _) => ("Paste a payment link", false),
        (Some(Err(_)), _) => ("Check the link", false),
        (_, None) => ("Enter an amount", false),
        (_, Some(a)) if a > snap.available_wallet_balance() => ("Not enough XCR available", false),
        _ => ("Review payment", true),
    };
    if primary_button(ui, pal, label, can).clicked()
        && let (Some(Ok(i)), Some(amount)) = (info, amount)
    {
        let mut r = Review::new(
            "You're paying",
            format!("Pay {}", amount.format_display()),
            UserCommand::Payments(PaymentsAction::PayWithCoveredFee {
                link: link.clone(),
                amount,
            }),
        )
        .hero(snap.display_amount(amount))
        .address("To", i.recipient.clone())
        .line("Network fee", format!("Covered by {}", i.cover_host))
        .line("Total", snap.display_amount(amount))
        .line("Network", network_label(snap.active_mode));
        if let Some(m) = i.memo {
            r = r.line("Note", m);
        }
        review::request(
            ui.ctx(),
            r.warn(format!(
                "Your wallet sends the signed payment to {}, which adds the fee and submits it. If it doesn't, nothing is spent.",
                i.cover_host
            ))
            .warn("Check the address. Payments can't be undone."),
        );
    }
}

fn ask_for_cover(
    ui: &mut egui::Ui,
    snap: &UiSnapshot,
    pal: &ThemePalette,
    st: &mut PaymentsUi,
    cmd_tx: &Sender<UserCommand>,
) {
    let code = &snap.payments.fee_cover_request;
    if !code.is_empty() {
        pal.well_frame(10, 8).show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.label(
                RichText::new(
                    "Send this request to whoever covers the fee. It works for an hour and \
                     pays only the recipient you chose.",
                )
                .small()
                .strong()
                .color(pal.gold),
            );
            let head: String = code.chars().take(40).collect();
            ui.label(
                RichText::new(format!("{head}… ({} characters)", code.len()))
                    .small()
                    .monospace()
                    .color(pal.muted),
            );
            ui.horizontal(|ui| {
                if ui.button("📋 Copy request").clicked() {
                    ui.ctx().copy_text(code.clone());
                }
                if ui.button("Done").clicked() {
                    send(cmd_tx, PaymentsAction::DismissFeeCoverRequest);
                }
            });
        });
        return;
    }
    ui.columns(2, |c| {
        c[0].label("To (@handle or xcr1_ address)");
        c[0].add(
            egui::TextEdit::singleline(&mut st.ask_to)
                .hint_text("@shop")
                .desired_width(f32::INFINITY),
        );
        c[1].label("Amount (XCR)");
        c[1].add(
            egui::TextEdit::singleline(&mut st.ask_amount)
                .hint_text("5.00")
                .desired_width(f32::INFINITY),
        );
    });
    let to = st.ask_to.trim().to_owned();
    let to_ok = matches!(
        xcr_sdk::parse_recipient(&to).map(|p| p.recipient),
        Ok(xcr_sdk::Recipient::Pocket(_) | xcr_sdk::Recipient::Handle(_))
    );
    let amount = parse_decimal_xcr(st.ask_amount.trim()).filter(|a| !a.is_zero());
    let (label, can) = if to.is_empty() {
        ("Enter a recipient", false)
    } else if !to_ok {
        ("Use an @handle or xcr1_ address", false)
    } else if amount.is_none() {
        ("Enter an amount", false)
    } else if amount.is_some_and(|a| a > snap.available_wallet_balance()) {
        ("Not enough XCR available", false)
    } else {
        ("Review request", true)
    };
    if primary_button(ui, pal, label, can).clicked()
        && let Some(amount) = amount
    {
        review::request(
            ui.ctx(),
            Review::new(
                "You're signing a payment for someone else to send",
                "Sign request",
                UserCommand::Payments(PaymentsAction::MakeFeeCoverRequest {
                    to: to.clone(),
                    amount,
                }),
            )
            .hero(snap.display_amount(amount))
            .address("To", to)
            .line("Network fee", "Paid by whoever covers it")
            .line("Works for", "1 hour")
            .line("Network", network_label(snap.active_mode))
            .warn("Whoever covers the fee can send this payment until it expires. It can only pay this recipient this amount.")
            .warn("Check the address. Payments can't be undone."),
        );
    }
}

fn cover_someones_fee(
    ui: &mut egui::Ui,
    snap: &UiSnapshot,
    pal: &ThemePalette,
    st: &mut PaymentsUi,
) {
    ui.label("Their request (xcrfeecover1_…)");
    ui.add(
        egui::TextEdit::singleline(&mut st.cover_code)
            .hint_text("xcrfeecover1_…")
            .desired_width(f32::INFINITY),
    );
    let code = st.cover_code.trim().to_owned();
    let req = (!code.is_empty()).then(|| xcr_cli::payments::read_fee_cover_code(&code, now_unix()));
    if let Some(Err(e)) = &req {
        ui.label(RichText::new(format!("⚠ {e}")).small().color(pal.red));
    }
    let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
    let (label, can) = match &req {
        None => ("Paste a request", false),
        Some(Err(_)) => ("Check the request", false),
        Some(Ok(_)) if fee > snap.available_wallet_balance() => {
            ("Not enough XCR for the fee", false)
        }
        Some(Ok(_)) => ("Review", true),
    };
    if primary_button(ui, pal, label, can).clicked()
        && let Some(Ok(r)) = req
    {
        review::request(
            ui.ctx(),
            Review::new(
                "You're covering a network fee",
                format!("Pay fee of {}", fee.format_display()),
                UserCommand::Payments(PaymentsAction::CoverFee { code: code.clone() }),
            )
            .hero(snap.display_amount(fee))
            .line("Their payment", snap.display_amount(r.amount))
            .line("From", short(&r.payer()))
            .address("To", xcr_types::Hash32(r.recipient.0).to_hex())
            .line("Expires", format_utc_minute(r.grant.expiry_unix))
            .warn("You pay only the network fee. Their payment comes from their own wallet."),
        );
    }
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc;

    use egui_kittest::Harness;
    use egui_kittest::kittest::Queryable;
    use xcr_cli::payments::IssuedKey;
    use xcr_types::Hash32;

    use super::*;

    fn harness(snap: UiSnapshot, tx: Sender<UserCommand>) -> Harness<'static> {
        harness_with(snap, tx, PaymentsUi::default())
    }

    fn harness_with(
        snap: UiSnapshot,
        tx: Sender<UserCommand>,
        mut st: PaymentsUi,
    ) -> Harness<'static> {
        let pal = ThemePalette::light();
        let h = Harness::builder()
            .with_size(egui::vec2(900.0, 1100.0))
            .build(move |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| {
                    egui::ScrollArea::vertical()
                        .show(ui, |ui| render(ui, &snap, &pal, &mut st, &tx));
                });
                review::show(ctx, &pal, &tx);
            });
        crate::theme_qr::install_fonts(&h.ctx);
        crate::theme_qr::apply_credits_theme(&h.ctx, false);
        h
    }

    fn unlocked() -> UiSnapshot {
        UiSnapshot {
            initialized: true,
            ..UiSnapshot::default()
        }
    }

    fn drain(rx: &mpsc::Receiver<UserCommand>) -> Vec<PaymentsAction> {
        rx.try_iter()
            .filter_map(|c| match c {
                UserCommand::Payments(a) => Some(a),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn revoking_a_key_goes_through_the_review_dialog() {
        let (tx, rx) = mpsc::channel();
        let mut snap = unlocked();
        let id = Hash32([0x42; 32]);
        snap.payments.limited_keys.push(IssuedKey {
            session_id: id,
            label: String::from("Arcade"),
            max_spend: Amount::from_credits(5).unwrap(),
            allowed_recipient: None,
            expiry_unix: u64::MAX,
            spent: Some(Amount::from_credits(1).unwrap()),
            revoked: false,
        });
        let mut h = harness(snap, tx);
        h.run();
        // Opening the tab loads the key list.
        assert_eq!(drain(&rx), vec![PaymentsAction::RefreshLimitedKeys]);
        h.get_by_label("Revoke").click();
        h.run();
        assert!(drain(&rx).is_empty(), "revoked without a review");
        h.get_by_label("Revoke key").click();
        h.run();
        assert_eq!(
            drain(&rx),
            vec![PaymentsAction::RevokeLimitedKey { session_id: id }]
        );
    }

    #[test]
    fn a_locked_wallet_shows_nothing() {
        let (tx, rx) = mpsc::channel();
        let snap = UiSnapshot {
            locked: true,
            ..unlocked()
        };
        let mut h = harness(snap, tx);
        h.run();
        assert!(h.query_by_label("🔑 Limited keys").is_none());
        assert!(drain(&rx).is_empty());
    }

    #[test]
    fn covering_a_friends_fee_shows_what_you_pay_before_sending() {
        let (tx, rx) = mpsc::channel();
        let shop = Address::from_bytes([0x77; 32]);
        let req = xcr_sdk::checkout::FeeCoverRequest::build(
            &[0x61; 32],
            shop,
            Amount::from_credits(3).unwrap(),
            "",
            now_unix(),
            [5; 32],
        )
        .unwrap();
        let code = req.to_code();
        let snap = UiSnapshot {
            balance: Amount::from_credits(1).unwrap(),
            ..unlocked()
        };
        let st = PaymentsUi {
            cover_code: code.clone(),
            ..PaymentsUi::default()
        };
        let mut h = harness_with(snap, tx, st);
        h.run();
        drain(&rx);
        h.get_by_label("Cover someone's fee").click();
        h.run();
        h.get_by_label("Review").click();
        h.run();
        assert!(drain(&rx).is_empty(), "covered without a review");
        // The review names the recipient in full and the fee as the only cost.
        assert_eq!(
            h.query_all_by_label("7777").count(),
            16,
            "full address in groups of four"
        );
        let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
        h.get_by_label(&format!("Pay fee of {}", fee.format_display()))
            .click();
        h.run();
        assert_eq!(drain(&rx), vec![PaymentsAction::CoverFee { code }]);
    }
}
