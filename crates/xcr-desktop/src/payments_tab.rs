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
use crate::kit;
use crate::review::{self, Review};
use crate::shell::Cx;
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
    pre_from: String,
    pre_to: String,
    pre_amount: String,
    pre_unsigned_in: String,
    pre_signed_in: String,
    pre_saved: Option<Result<String, String>>,
    qr_cache: Option<(String, xcr_sdk::QrCode)>,
    /// A section to open on the next frame, after a code was pasted into the Send box.
    open_next: Option<&'static str>,
    pb_source: String,
    pb_pay_amount: String,
    pb_make_label: String,
    pb_make_amount: String,
    pb_gateway: String,
    pb_qr: Option<(String, xcr_sdk::QrCode)>,
    local_link: String,
    local_make_price: String,
    local_make_currency: usize,
    local_make_memo: String,
    local_qr: Option<(String, xcr_sdk::QrCode)>,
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
            pre_from: String::new(),
            pre_to: String::new(),
            pre_amount: String::new(),
            pre_unsigned_in: String::new(),
            pre_signed_in: String::new(),
            pre_saved: None,
            qr_cache: None,
            open_next: None,
            pb_source: String::new(),
            pb_pay_amount: String::new(),
            pb_make_label: String::new(),
            pb_make_amount: String::new(),
            pb_gateway: String::new(),
            pb_qr: None,
            local_link: String::new(),
            local_make_price: String::new(),
            local_make_currency: 0,
            local_make_memo: String::new(),
            local_qr: None,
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

/// Pay {203a} Request: invoices priced in dollars or euros, pay buttons, and the home for
/// merchant tools.
pub fn render_requests(ui: &mut egui::Ui, cx: &Cx, st: &mut PaymentsUi) {
    let (snap, cmd_tx, pal) = (cx.snap, cx.host.cmd_tx, &cx.th.pal);
    if !snap.initialized || snap.locked {
        return;
    }
    if kit::wide(ui) {
        kit::columns(ui, 2, |c| {
            local_currency_card(&mut c[0], snap, pal, st, cmd_tx);
            pay_buttons_card(&mut c[1], snap, pal, st, cmd_tx);
        });
    } else {
        local_currency_card(ui, snap, pal, st, cmd_tx);
        pay_buttons_card(ui, snap, pal, st, cmd_tx);
    }
    kit::card(ui, &cx.th, "Merchant tools", |ui| {
        kit::coming_later(
            ui,
            &cx.th,
            xcr_ui::Icon::Merchant,
            "Shop tools and compliance reports",
            "Takings, refunds and the reports a business needs will live here.",
        );
    });
}

/// Pay {203a} More: pre-signed transfers on their payment lanes, limited keys and covered fees.
pub fn render_more(ui: &mut egui::Ui, cx: &Cx, st: &mut PaymentsUi) {
    let (snap, cmd_tx, pal) = (cx.snap, cx.host.cmd_tx, &cx.th.pal);
    if !snap.initialized || snap.locked {
        return;
    }
    let here = (snap.pocket_address, snap.active_mode);
    if st.loaded_for != Some(here) {
        st.loaded_for = Some(here);
        send(cmd_tx, PaymentsAction::RefreshLimitedKeys);
    }
    if kit::wide(ui) {
        kit::columns(ui, 2, |c| {
            presigned_card(&mut c[0], snap, pal, st, cmd_tx);
            limited_keys_card(&mut c[1], snap, pal, st, cmd_tx);
            covered_fees_card(&mut c[1], snap, pal, st, cmd_tx);
        });
    } else {
        presigned_card(ui, snap, pal, st, cmd_tx);
        limited_keys_card(ui, snap, pal, st, cmd_tx);
        covered_fees_card(ui, snap, pal, st, cmd_tx);
    }
}

fn short(addr: &Address) -> String {
    addr.short_hex()
}

/// `Some(true)` once for the section a pasted code asked to open, so the header opens.
fn force_open(st: &mut PaymentsUi, key: &str) -> Option<bool> {
    (st.open_next == Some(key)).then(|| {
        st.open_next = None;
        true
    })
}

/// Moves a code pasted into the Send box (a prepared or signed transfer, a covered-fee request
/// or link...) to the card that handles it, opens that card, and says which Pay segment it's on.
pub fn take_code_from_send_box(st: &mut PaymentsUi, send_to: &mut String) -> Option<usize> {
    let t = send_to.trim();
    let (field, key) = if t.starts_with(xcr_sdk::PresignedTransfer::PREFIX) {
        if t.contains(':') {
            (&mut st.pre_signed_in, "presigned_send")
        } else {
            (&mut st.pre_unsigned_in, "presigned_sign")
        }
    } else if t.starts_with(xcr_sdk::checkout::FeeCoverRequest::PREFIX) {
        (&mut st.cover_code, "cover_someone")
    } else if xcr_sdk::checkout::fee_cover_url(t).is_some() {
        (&mut st.cover_link, "pay_covered_link")
    } else if xcr_sdk::checkout::LocalCurrencyInvoice::parse(t).is_some() {
        (&mut st.local_link, "pay_local_invoice")
    } else if t.contains("/api/pay-button") || t.starts_with("{\"schema\":\"xcr-pay") {
        (&mut st.pb_source, "open_pay_button")
    } else {
        return None;
    };
    *field = t.to_owned();
    st.open_next = Some(key);
    send_to.clear();
    Some(if matches!(key, "pay_local_invoice" | "open_pay_button") {
        2
    } else {
        3
    })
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
    kit::card(ui, &kit::theme(pal), "Limited keys", |ui| {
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
                    if ui.button("Copy key").clicked() {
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
        if !snap.payments.limited_keys.is_empty() && ui.small_button("Refresh").clicked() {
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
            .desired_width(ui.available_width() - 16.0),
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
    kit::card(ui, &kit::theme(pal), "Fee covered by someone else", |ui| {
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
            .open(force_open(st, "pay_covered_link"))
            .show(ui, |ui| pay_covered_link(ui, snap, pal, st));
        egui::CollapsingHeader::new("Ask someone to cover your fee")
            .id_salt("ask_cover")
            .show(ui, |ui| ask_for_cover(ui, snap, pal, st, cmd_tx));
        egui::CollapsingHeader::new("Cover someone's fee")
            .id_salt("cover_someone")
            .open(force_open(st, "cover_someone"))
            .show(ui, |ui| cover_someones_fee(ui, snap, pal, st));
    });
}

fn pay_covered_link(ui: &mut egui::Ui, snap: &UiSnapshot, pal: &ThemePalette, st: &mut PaymentsUi) {
    ui.label("Payment link (xcr:… with the shop's cover offer)");
    ui.add(
        egui::TextEdit::singleline(&mut st.cover_link)
            .hint_text("xcr:…?amount=4.95&cover=http://…")
            .desired_width(ui.available_width() - 16.0),
    );
    let link = st.cover_link.trim().to_owned();
    let info = (!link.is_empty()).then(|| xcr_cli::payments::read_covered_link(&link));
    if let Some(Err(e)) = &info {
        ui.label(RichText::new(e.to_string()).small().color(pal.red));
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
                .desired_width(ui.available_width() - 16.0),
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
                if ui.button("Copy request").clicked() {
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
            .desired_width(ui.available_width() - 16.0),
    );
    let code = st.cover_code.trim().to_owned();
    let req = (!code.is_empty()).then(|| xcr_cli::payments::read_fee_cover_code(&code, now_unix()));
    if let Some(Err(e)) = &req {
        ui.label(RichText::new(e.to_string()).small().color(pal.red));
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

// ---------------------------------------------------------------------------------------------
// Pre-signed transfers
// ---------------------------------------------------------------------------------------------

/// Saves `text` to the Downloads folder (or the app folder), returning where.
fn save_text(app_hint: &str, text: &str) -> Result<std::path::PathBuf, String> {
    let dir = std::env::var_os("USERPROFILE")
        .or_else(|| std::env::var_os("HOME"))
        .map(|h| std::path::PathBuf::from(h).join("Downloads"))
        .filter(|d| d.is_dir())
        .ok_or_else(|| String::from("Couldn't find your Downloads folder."))?;
    let path = dir.join(app_hint);
    std::fs::write(&path, text).map_err(|e| format!("Couldn't save: {e}"))?;
    Ok(path)
}

fn presigned_card(
    ui: &mut egui::Ui,
    snap: &UiSnapshot,
    pal: &ThemePalette,
    st: &mut PaymentsUi,
    cmd_tx: &Sender<UserCommand>,
) {
    kit::card(ui, &kit::theme(pal), "Pre-signed transfers", |ui| {
        ui.label(
            RichText::new(
                "Prepare a transfer on an online device, sign it on the device that holds the \
                 key (it can stay offline), and send it whenever you like. Each one uses its own \
                 payment lane, so it stays valid while you keep paying as usual.",
            )
            .small()
            .color(pal.muted),
        );
        ui.add_space(4.0);
        egui::CollapsingHeader::new("1. Prepare")
            .id_salt("presigned_prepare")
            .show(ui, |ui| presigned_prepare(ui, snap, pal, st, cmd_tx));
        egui::CollapsingHeader::new("2. Sign")
            .id_salt("presigned_sign")
            .open(force_open(st, "presigned_sign"))
            .show(ui, |ui| presigned_sign(ui, snap, pal, st, cmd_tx));
        egui::CollapsingHeader::new("3. Send")
            .id_salt("presigned_send")
            .open(force_open(st, "presigned_send"))
            .show(ui, |ui| presigned_send(ui, snap, pal, st));
    });
}

fn presigned_prepare(
    ui: &mut egui::Ui,
    snap: &UiSnapshot,
    pal: &ThemePalette,
    st: &mut PaymentsUi,
    cmd_tx: &Sender<UserCommand>,
) {
    let unsigned = &snap.payments.presigned_unsigned;
    if !unsigned.is_empty() {
        if st.qr_cache.as_ref().is_none_or(|(s, _)| s != unsigned) {
            st.qr_cache = xcr_sdk::QrCode::encode_str(unsigned)
                .ok()
                .map(|q| (unsigned.clone(), q));
        }
        ui.label(
            RichText::new("Scan or copy this into the signing device's step 2.")
                .small()
                .strong()
                .color(pal.gold),
        );
        ui.vertical_centered(|ui| {
            crate::theme_qr::draw_qr_code(
                ui,
                st.qr_cache.as_ref().map(|(_, q)| q),
                180.0,
                pal.border,
            );
        });
        ui.horizontal(|ui| {
            if ui.button("Copy").clicked() {
                ui.ctx().copy_text(unsigned.clone());
            }
            if ui.button("Use it here (step 2)").clicked() {
                st.pre_unsigned_in = unsigned.clone();
            }
            if ui.button("Done").clicked() {
                send(cmd_tx, PaymentsAction::DismissPresigned);
            }
        });
        return;
    }
    ui.label("From (leave empty for this wallet, or a cold wallet's xcr1_ address)");
    ui.add(
        egui::TextEdit::singleline(&mut st.pre_from)
            .hint_text(snap.short_address.as_str())
            .desired_width(ui.available_width() - 16.0),
    );
    ui.columns(2, |c| {
        c[0].label("To (@handle or xcr1_ address)");
        c[0].add(
            egui::TextEdit::singleline(&mut st.pre_to)
                .hint_text("@landlord")
                .desired_width(f32::INFINITY),
        );
        c[1].label("Amount (XCR)");
        c[1].add(
            egui::TextEdit::singleline(&mut st.pre_amount)
                .hint_text("250")
                .desired_width(f32::INFINITY),
        );
    });
    let to_ok = matches!(
        xcr_sdk::parse_recipient(st.pre_to.trim()).map(|p| p.recipient),
        Ok(xcr_sdk::Recipient::Pocket(_) | xcr_sdk::Recipient::Handle(_))
    );
    let amount = parse_decimal_xcr(st.pre_amount.trim()).filter(|a| !a.is_zero());
    let (label, can) = if st.pre_to.trim().is_empty() {
        ("Enter a recipient", false)
    } else if !to_ok {
        ("Use an @handle or xcr1_ address", false)
    } else if amount.is_none() {
        ("Enter an amount", false)
    } else {
        ("Prepare transfer", true)
    };
    // Preparing signs nothing and moves nothing, so there's no review here; signing has one.
    if primary_button(ui, pal, label, can).clicked()
        && let Some(amount) = amount
    {
        let from = if st.pre_from.trim().is_empty() {
            xcr_types::Hash32(snap.pocket_address.0).to_hex()
        } else {
            st.pre_from.trim().to_owned()
        };
        send(
            cmd_tx,
            PaymentsAction::PreparePresigned {
                from,
                to: st.pre_to.trim().to_owned(),
                amount,
            },
        );
    }
}

fn presigned_sign(
    ui: &mut egui::Ui,
    snap: &UiSnapshot,
    pal: &ThemePalette,
    st: &mut PaymentsUi,
    cmd_tx: &Sender<UserCommand>,
) {
    let signed = &snap.payments.presigned_signed;
    if !signed.is_empty() {
        ui.label(
            RichText::new(format!(
                "Signed. Carry it to an online device's step 3 and send it when you're ready. It \
                 is {} characters (too long for one QR code), so copy it or save it to a file.",
                signed.len()
            ))
            .small()
            .strong()
            .color(pal.gold),
        );
        ui.horizontal(|ui| {
            if ui.button("Copy").clicked() {
                ui.ctx().copy_text(signed.clone());
            }
            if ui.button("Save to Downloads").clicked() {
                let name = format!("credits-presigned-{}.txt", now_unix());
                st.pre_saved =
                    Some(save_text(&name, signed).map(|p| format!("Saved to {}", p.display())));
            }
            if ui.button("Use it here (step 3)").clicked() {
                st.pre_signed_in = signed.clone();
            }
            if ui.button("Done").clicked() {
                st.pre_saved = None;
                send(cmd_tx, PaymentsAction::DismissPresigned);
            }
        });
        match &st.pre_saved {
            Some(Ok(m)) => {
                ui.label(RichText::new(m.to_string()).small().color(pal.green));
            }
            Some(Err(e)) => {
                ui.label(RichText::new(e.to_string()).small().color(pal.red));
            }
            None => {}
        }
        return;
    }
    ui.label("Prepared transfer (xcrpresigned1_…)");
    ui.add(
        egui::TextEdit::singleline(&mut st.pre_unsigned_in)
            .hint_text("xcrpresigned1_…")
            .desired_width(ui.available_width() - 16.0),
    );
    let code = st.pre_unsigned_in.trim().to_owned();
    let t = (!code.is_empty()).then(|| xcr_cli::payments::read_presigned_unsigned(&code));
    let mine = matches!(&t, Some(Ok(t)) if t.sender == snap.pocket_address);
    match &t {
        Some(Err(e)) => {
            ui.label(RichText::new(e.to_string()).small().color(pal.red));
        }
        Some(Ok(_)) if !mine => {
            ui.label(
                RichText::new("This transfer is from another wallet. Sign it on that wallet.")
                    .small()
                    .color(pal.red),
            );
        }
        _ => {}
    }
    let (label, can) = match &t {
        None => ("Paste a prepared transfer", false),
        Some(Err(_)) => ("Check the transfer", false),
        Some(Ok(_)) if !mine => ("Not from this wallet", false),
        Some(Ok(_)) => ("Review", true),
    };
    if primary_button(ui, pal, label, can).clicked()
        && let Some(Ok(t)) = t
    {
        review::request(
            ui.ctx(),
            Review::new(
                "You're signing a transfer to send later",
                "Sign transfer",
                UserCommand::Payments(PaymentsAction::SignPresigned { unsigned: code }),
            )
            .hero(snap.display_amount(t.amount))
            .address("To", xcr_types::Hash32(t.recipient.0).to_hex())
            .line("From", "This wallet")
            .line("Network fee", snap.display_amount(t.fee))
            .line("Total", snap.display_amount(t.amount.saturating_add(t.fee)))
            .line("Payment lane", format!("{} (slot {})", t.lane_id, t.lane_seq))
            .warn("Anyone holding the signed transfer can send it, once, at any time. It doesn't expire: to stop it, use Cancel in step 3.")
            .warn("Check the address. Payments can't be undone."),
        );
    }
}

fn presigned_send(ui: &mut egui::Ui, snap: &UiSnapshot, pal: &ThemePalette, st: &mut PaymentsUi) {
    ui.label("Signed transfer");
    ui.add(
        egui::TextEdit::singleline(&mut st.pre_signed_in)
            .hint_text("xcrpresigned1_…:…:…")
            .desired_width(ui.available_width() - 16.0),
    );
    let code = st.pre_signed_in.trim().to_owned();
    let s = (!code.is_empty()).then(|| xcr_cli::payments::read_presigned_signed(&code));
    if let Some(Err(e)) = &s {
        ui.label(RichText::new(e.to_string()).small().color(pal.red));
    }
    let (label, can) = match &s {
        None => ("Paste a signed transfer", false),
        Some(Err(_)) => ("Check the transfer", false),
        Some(Ok(_)) => ("Review", true),
    };
    let mine = matches!(&s, Some(Ok(s)) if s.transfer.sender == snap.pocket_address);
    ui.horizontal(|ui| {
        let w = if mine {
            (ui.available_width() - 8.0) / 2.0
        } else {
            ui.available_width()
        };
        let go = ui.add_enabled(
            can,
            egui::Button::new(RichText::new(label).strong()).min_size(egui::vec2(w, 36.0)),
        );
        if go.clicked()
            && let Some(Ok(s)) = &s
        {
            let t = &s.transfer;
            review::request(
                ui.ctx(),
                Review::new(
                    "You're sending a pre-signed transfer",
                    format!("Send {}", t.amount.format_display()),
                    UserCommand::Payments(PaymentsAction::BroadcastPresigned {
                        signed: code.clone(),
                    }),
                )
                .hero(snap.display_amount(t.amount))
                .address("To", xcr_types::Hash32(t.recipient.0).to_hex())
                .line("From", t.sender.short_hex())
                .line("Network fee", snap.display_amount(t.fee))
                .line("Total", snap.display_amount(t.amount.saturating_add(t.fee)))
                .line("Network", network_label(snap.active_mode))
                .warn("Check the address. Payments can't be undone."),
            );
        }
        if mine
            && ui
                .add(egui::Button::new("Cancel it").min_size(egui::vec2(w, 36.0)))
                .clicked()
            && let Some(Ok(s)) = &s
        {
            let t = &s.transfer;
            review::request(
                ui.ctx(),
                Review::new(
                    "You're cancelling a pre-signed transfer",
                    "Cancel transfer",
                    UserCommand::Payments(PaymentsAction::CancelPresigned { code: code.clone() }),
                )
                .hero(format!("Cancel {}", snap.display_amount(t.amount)))
                .address("It would have paid", xcr_types::Hash32(t.recipient.0).to_hex())
                .line("Network fee", snap.display_amount(t.fee))
                .warn("This uses the transfer's lane slot for a tiny payment to yourself, so the signed transfer can never be sent. It fails if it was already sent."),
            );
        }
    });
}

// ---------------------------------------------------------------------------------------------
// Pay buttons
// ---------------------------------------------------------------------------------------------

/// What a pay button pays to when this wallet creates one: its handle, or its full address.
fn my_pay_target(snap: &UiSnapshot) -> String {
    if snap.claimed_handle.trim().is_empty() {
        xcr_types::Hash32(snap.pocket_address.0).to_hex()
    } else {
        snap.claimed_handle.trim().to_owned()
    }
}

fn pay_buttons_card(
    ui: &mut egui::Ui,
    snap: &UiSnapshot,
    pal: &ThemePalette,
    st: &mut PaymentsUi,
    cmd_tx: &Sender<UserCommand>,
) {
    kit::card(ui, &kit::theme(pal), "Pay buttons", |ui| {
        ui.label(
            RichText::new(
                "A pay button is a payment a website offers. Open one to see exactly what it \
                 pays and to whom before you pay, or make one for your own site.",
            )
            .small()
            .color(pal.muted),
        );
        ui.add_space(4.0);
        egui::CollapsingHeader::new("Open a pay button")
            .id_salt("open_pay_button")
            .open(force_open(st, "open_pay_button"))
            .show(ui, |ui| open_pay_button_ui(ui, snap, pal, st, cmd_tx));
        egui::CollapsingHeader::new("Make a pay button")
            .id_salt("make_pay_button")
            .show(ui, |ui| make_pay_button_ui(ui, snap, pal, st));
    });
}

fn open_pay_button_ui(
    ui: &mut egui::Ui,
    snap: &UiSnapshot,
    pal: &ThemePalette,
    st: &mut PaymentsUi,
    cmd_tx: &Sender<UserCommand>,
) {
    let Some(opened) = &snap.payments.pay_button else {
        ui.label("Pay button address (http://…/api/pay-button?…), its code, or an xcr: link");
        ui.add(
            egui::TextEdit::singleline(&mut st.pb_source)
                .hint_text("http://shop.example/api/pay-button?amount=5.00&label=Coffee")
                .desired_width(ui.available_width() - 16.0),
        );
        let can = !st.pb_source.trim().is_empty();
        if primary_button(
            ui,
            pal,
            if can { "Open" } else { "Paste a pay button" },
            can,
        )
        .clicked()
        {
            send(
                cmd_tx,
                PaymentsAction::OpenPayButton {
                    source: st.pb_source.trim().to_owned(),
                },
            );
        }
        return;
    };
    let b = &opened.button;
    pal.well_frame(10, 8).show(ui, |ui| {
        ui.set_min_width(ui.available_width());
        ui.label(RichText::new(&b.title).strong());
        if !b.label.is_empty() {
            ui.label(&b.label);
        }
        if !b.description.is_empty() {
            ui.label(RichText::new(&b.description).small().color(pal.muted));
        }
        let from = if opened.from_host.is_empty() {
            String::from("pasted")
        } else {
            format!("from {}", opened.from_host)
        };
        ui.label(
            RichText::new(format!("Pay button {from}"))
                .small()
                .color(pal.muted),
        );
    });
    for action in &b.actions {
        let choice = xcr_cli::payments::read_pay_button_choice(action);
        ui.horizontal(|ui| match &choice {
            Ok(c) => {
                let amount = c.amount.or_else(|| {
                    parse_decimal_xcr(st.pb_pay_amount.trim()).filter(|a| !a.is_zero())
                });
                if c.amount.is_none() {
                    ui.add(
                        egui::TextEdit::singleline(&mut st.pb_pay_amount)
                            .hint_text("Amount")
                            .desired_width(90.0),
                    );
                }
                let enough = amount.is_some_and(|a| {
                    let fee = if c.covered_by.is_some() {
                        Amount::ZERO
                    } else {
                        Amount::from_bits(MIN_BASE_FEE_BITS)
                    };
                    a.saturating_add(fee) <= snap.available_wallet_balance()
                });
                let label = if amount.is_none() {
                    String::from("Enter an amount")
                } else if !enough {
                    String::from("Not enough XCR")
                } else {
                    c.label.clone()
                };
                if ui
                    .add_enabled(amount.is_some() && enough, egui::Button::new(label))
                    .clicked()
                    && let Some(amount) = amount
                {
                    review::request(ui.ctx(), pay_button_review(snap, opened, c, amount));
                }
            }
            Err(e) => {
                ui.label(
                    RichText::new(format!("{}: {e}", action.label))
                        .small()
                        .color(pal.red),
                );
            }
        });
    }
    if ui.small_button("Close").clicked() {
        send(cmd_tx, PaymentsAction::DismissPayButton);
    }
}

fn pay_button_review(
    snap: &UiSnapshot,
    opened: &xcr_cli::payments::OpenedPayButton,
    c: &xcr_cli::payments::PayButtonChoice,
    amount: Amount,
) -> Review {
    let source = if opened.from_host.is_empty() {
        String::from("A pasted pay button")
    } else {
        opened.from_host.clone()
    };
    let (command, fee_line, total) = match &c.covered_by {
        Some(host) => (
            UserCommand::Payments(PaymentsAction::PayWithCoveredFee {
                link: c.href.clone(),
                amount,
            }),
            format!("Covered by {host}"),
            amount,
        ),
        None => {
            let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
            (
                UserCommand::SendSimplePayment {
                    to: c.recipient.as_str().to_owned(),
                    amount_str: amount.to_decimal_string(),
                    memo: c.memo.clone().unwrap_or_default(),
                },
                format!("{} (at most)", fee.format_display()),
                amount.saturating_add(fee),
            )
        }
    };
    let mut r = Review::new(
        "You're paying a pay button",
        format!("Pay {}", amount.format_display()),
        command,
    )
    .hero(snap.display_amount(amount))
    .address("To", c.recipient.as_str())
    .line("Pay button", source)
    .line("Choice", c.label.clone())
    .line("Network fee", fee_line)
    .line("Total (at most)", snap.display_amount(total))
    .line("Network", network_label(snap.active_mode));
    if let Some(m) = &c.memo {
        r = r.line("Note", m.clone());
    }
    r.warn("A website chose this recipient and amount. Check them before you pay; payments can't be undone.")
}

fn make_pay_button_ui(
    ui: &mut egui::Ui,
    snap: &UiSnapshot,
    pal: &ThemePalette,
    st: &mut PaymentsUi,
) {
    ui.columns(2, |c| {
        c[0].label("What it's for");
        c[0].add(
            egui::TextEdit::singleline(&mut st.pb_make_label)
                .hint_text("Coffee")
                .desired_width(f32::INFINITY),
        );
        c[1].label("Amount (XCR)");
        c[1].add(
            egui::TextEdit::singleline(&mut st.pb_make_amount)
                .hint_text("4.95")
                .desired_width(f32::INFINITY),
        );
    });
    let Some(amount) = parse_decimal_xcr(st.pb_make_amount.trim()).filter(|a| !a.is_zero()) else {
        ui.label(
            RichText::new("Enter an amount to make the button.")
                .small()
                .color(pal.muted),
        );
        return;
    };
    let label = if st.pb_make_label.trim().is_empty() {
        "Payment"
    } else {
        st.pb_make_label.trim()
    };
    let target = my_pay_target(snap);
    let button =
        xcr_sdk::checkout::PayButton::standard(&target, &amount.to_decimal_string(), label);
    let link = button.actions[0].href.clone();
    if st.pb_qr.as_ref().is_none_or(|(s, _)| *s != link) {
        st.pb_qr = xcr_sdk::QrCode::encode_str(&link)
            .ok()
            .map(|q| (link.clone(), q));
    }
    ui.label(
        RichText::new(format!(
            "Pays {} to {}{}",
            amount.format_display(),
            if snap.claimed_handle.is_empty() {
                "your address "
            } else {
                ""
            },
            target
        ))
        .small()
        .color(pal.muted),
    );
    ui.vertical_centered(|ui| {
        crate::theme_qr::draw_qr_code(ui, st.pb_qr.as_ref().map(|(_, q)| q), 150.0, pal.border);
    });
    ui.horizontal_wrapped(|ui| {
        if ui.button("Copy payment link").clicked() {
            ui.ctx().copy_text(link.clone());
        }
        if ui.button("Copy pay button code").clicked() {
            ui.ctx().copy_text(button.to_json());
        }
    });
    ui.label(
        RichText::new(
            "Put the code on your website (or serve it from your Credits gateway's \
             /api/pay-button). If you run the gateway, this shows the button on any page:",
        )
        .small()
        .color(pal.muted),
    );
    ui.add(
        egui::TextEdit::singleline(&mut st.pb_gateway)
            .hint_text("Your gateway, e.g. http://shop.example:8080")
            .desired_width(ui.available_width() - 16.0),
    );
    if !st.pb_gateway.trim().is_empty() {
        let html = xcr_sdk::checkout::pay_button_embed_html(
            st.pb_gateway.trim(),
            &amount.to_decimal_string(),
            label,
        );
        ui.label(RichText::new(&html).small().monospace().color(pal.muted));
        if ui.button("Copy web page code").clicked() {
            ui.ctx().copy_text(html);
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Local-currency invoices
// ---------------------------------------------------------------------------------------------

/// Currencies offered when making an invoice.
const INVOICE_CURRENCIES: [&str; 2] = ["USD", "EUR"];

fn local_currency_card(
    ui: &mut egui::Ui,
    snap: &UiSnapshot,
    pal: &ThemePalette,
    st: &mut PaymentsUi,
    cmd_tx: &Sender<UserCommand>,
) {
    kit::card(ui, &kit::theme(pal), "Invoices in dollars or euros", |ui| {
        ui.label(
            RichText::new(
                "Priced in a local currency and paid in XCR at the network's reference price, \
                 the middle of what independent reporters say XCR is worth.",
            )
            .small()
            .color(pal.muted),
        );
        ui.add_space(4.0);
        egui::CollapsingHeader::new("Pay an invoice")
            .id_salt("pay_local_invoice")
            .open(force_open(st, "pay_local_invoice"))
            .show(ui, |ui| pay_local_invoice(ui, snap, pal, st, cmd_tx));
        egui::CollapsingHeader::new("Make an invoice")
            .id_salt("make_local_invoice")
            .show(ui, |ui| make_local_invoice(ui, snap, pal, st));
    });
}

fn pay_local_invoice(
    ui: &mut egui::Ui,
    snap: &UiSnapshot,
    pal: &ThemePalette,
    st: &mut PaymentsUi,
    cmd_tx: &Sender<UserCommand>,
) {
    ui.label("Invoice link (xcr:…?price=…&currency=…)");
    ui.add(
        egui::TextEdit::singleline(&mut st.local_link)
            .hint_text("xcr:@cafe?price=15.00&currency=USD")
            .desired_width(ui.available_width() - 16.0),
    );
    let link = st.local_link.trim().to_owned();
    let inv = (!link.is_empty()).then(|| xcr_cli::payments::read_local_invoice(&link));
    if let Some(Err(e)) = &inv {
        ui.label(RichText::new(e.to_string()).small().color(pal.red));
    }
    let Some(Ok(inv)) = inv else {
        let label = if link.is_empty() {
            "Paste an invoice"
        } else {
            "Check the invoice"
        };
        primary_button(ui, pal, label, false);
        return;
    };
    ui.label(
        RichText::new(format!(
            "{} to {}{}",
            inv.price_text(),
            inv.recipient,
            inv.memo
                .as_ref()
                .map(|m| format!(" · {m}"))
                .unwrap_or_default()
        ))
        .strong(),
    );
    let quote = snap
        .payments
        .local_quote
        .as_ref()
        .filter(|q| q.link == link);
    let Some(q) = quote else {
        if primary_button(ui, pal, "Check the price", true).clicked() {
            send(
                cmd_tx,
                PaymentsAction::QuoteLocalCurrency {
                    invoice: link.clone(),
                },
            );
        }
        return;
    };
    let now = now_unix();
    ui.label(
        RichText::new(format!(
            "About {} at {} ({} reporters, updated {})",
            snap.display_amount(q.xcr_due),
            q.price_text(),
            q.reporters,
            format_utc_minute(q.updated_unix)
        ))
        .small()
        .color(if q.is_stale(now) { pal.gold } else { pal.muted }),
    );
    let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
    let (label, can) = if q.max_xcr.saturating_add(fee) > snap.available_wallet_balance() {
        ("Not enough XCR available", false)
    } else {
        ("Review payment", true)
    };
    ui.horizontal(|ui| {
        if ui.small_button("Check again").clicked() {
            send(
                cmd_tx,
                PaymentsAction::QuoteLocalCurrency {
                    invoice: link.clone(),
                },
            );
        }
    });
    if primary_button(ui, pal, label, can).clicked() {
        review::request(ui.ctx(), local_invoice_review(snap, q, now));
    }
}

fn local_invoice_review(snap: &UiSnapshot, q: &xcr_cli::payments::LocalQuote, now: u64) -> Review {
    let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
    let mut r = Review::new(
        "You're paying an invoice",
        format!("Pay {}", q.invoice.price_text()),
        UserCommand::Payments(PaymentsAction::PayLocalCurrency {
            invoice: q.link.clone(),
            max_xcr: q.max_xcr,
        }),
    )
    .hero(q.invoice.price_text())
    .address("To", q.invoice.recipient.clone())
    .line("In XCR, about", snap.display_amount(q.xcr_due))
    .line("At most", snap.display_amount(q.max_xcr))
    .line("Reference price", q.price_text())
    .line(
        "Price from",
        format!(
            "{} reporters, {}",
            q.reporters,
            format_utc_minute(q.updated_unix)
        ),
    )
    .line("Network fee", snap.display_amount(fee))
    .line("Network", network_label(snap.active_mode));
    if let Some(i) = &q.invoice.invoice {
        r = r.line("Invoice", i.clone());
    }
    if let Some(m) = &q.invoice.memo {
        r = r.line("Note", m.clone());
    }
    if q.is_stale(now) {
        r = r.warn("The reference price hasn't been updated for over an hour.");
    }
    r.warn(format!(
        "The network converts at its reference price when the payment settles. If that comes to more than {}, nothing is paid.",
        snap.display_amount(q.max_xcr)
    ))
    .warn("Check the address. Payments can't be undone.")
}

fn make_local_invoice(
    ui: &mut egui::Ui,
    snap: &UiSnapshot,
    pal: &ThemePalette,
    st: &mut PaymentsUi,
) {
    ui.horizontal(|ui| {
        ui.label("Price");
        ui.add(
            egui::TextEdit::singleline(&mut st.local_make_price)
                .hint_text("15.00")
                .desired_width(90.0),
        );
        for (i, c) in INVOICE_CURRENCIES.iter().enumerate() {
            ui.selectable_value(&mut st.local_make_currency, i, *c);
        }
    });
    ui.label("Note (optional)");
    ui.add(
        egui::TextEdit::singleline(&mut st.local_make_memo)
            .hint_text("Lunch")
            .desired_width(ui.available_width() - 16.0),
    );
    let Some(cents) = xcr_sdk::checkout::parse_cents(&st.local_make_price) else {
        ui.label(
            RichText::new("Enter a price like 15 or 15.50.")
                .small()
                .color(pal.muted),
        );
        return;
    };
    let inv = xcr_sdk::checkout::LocalCurrencyInvoice {
        recipient: xcr_types::Hash32(snap.pocket_address.0).to_hex(),
        currency: INVOICE_CURRENCIES[st.local_make_currency.min(INVOICE_CURRENCIES.len() - 1)]
            .to_owned(),
        fiat_cents: cents,
        invoice: None,
        memo: Some(st.local_make_memo.trim().to_owned()).filter(|m| !m.is_empty()),
    };
    let link = inv.to_uri();
    if st.local_qr.as_ref().is_none_or(|(s, _)| *s != link) {
        st.local_qr = xcr_sdk::QrCode::encode_str(&link)
            .ok()
            .map(|q| (link.clone(), q));
    }
    ui.label(
        RichText::new(format!(
            "Asks for {} paid in XCR to your address at the reference price when they pay.",
            inv.price_text()
        ))
        .small()
        .color(pal.muted),
    );
    ui.vertical_centered(|ui| {
        crate::theme_qr::draw_qr_code(ui, st.local_qr.as_ref().map(|(_, q)| q), 150.0, pal.border);
    });
    if ui.button("Copy invoice link").clicked() {
        ui.ctx().copy_text(link);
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
                if !crate::kit::fonts_ready(ctx) {
                    return;
                }
                egui::CentralPanel::default().show(ctx, |ui| {
                    egui::ScrollArea::vertical().show(ui, |ui| {
                        crate::shell::with_cx(&snap, &tx, |cx| {
                            render_requests(ui, cx, &mut st);
                            render_more(ui, cx, &mut st);
                        })
                    });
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
        assert!(h.query_by_label("Limited keys").is_none());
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

    #[test]
    fn sending_a_presigned_transfer_reviews_it_and_offers_cancel_to_its_owner() {
        let (tx, rx) = mpsc::channel();
        let seed = [0x19; 32];
        let me = xcr_sdk::pocket_keypair(&seed).address();
        let t = xcr_sdk::PresignedTransfer {
            sender: me,
            recipient: Address::from_bytes([0x88; 32]),
            lane_id: 77,
            lane_seq: 0,
            amount: Amount::from_credits(7).unwrap(),
            fee: Amount::from_bits(MIN_BASE_FEE_BITS),
        };
        let (pk, sig) = t.sign_offline(&seed).unwrap();
        let code = t.signed_code(&pk, &sig);
        let snap = UiSnapshot {
            pocket_address: me,
            ..unlocked()
        };
        let st = PaymentsUi {
            pre_signed_in: code.clone(),
            ..PaymentsUi::default()
        };
        let mut h = harness_with(snap, tx, st);
        h.run();
        drain(&rx);
        h.get_by_label("3. Send").click();
        h.run();
        assert!(h.query_by_label("Cancel it").is_some(), "owner can cancel");
        h.get_by_label("Review").click();
        h.run();
        assert!(drain(&rx).is_empty());
        h.get_by_label(&format!("Send {}", t.amount.format_display()))
            .click();
        h.run();
        assert_eq!(
            drain(&rx),
            vec![PaymentsAction::BroadcastPresigned { signed: code }]
        );
    }

    #[test]
    fn codes_pasted_into_the_send_box_move_to_their_card() {
        let mut st = PaymentsUi::default();
        let mut to = String::from("@maya");
        take_code_from_send_box(&mut st, &mut to);
        assert_eq!(to, "@maya", "an ordinary recipient stays put");

        let t = xcr_sdk::PresignedTransfer {
            sender: Address::from_bytes([1; 32]),
            recipient: Address::from_bytes([2; 32]),
            lane_id: 1,
            lane_seq: 0,
            amount: Amount::from_credits(1).unwrap(),
            fee: Amount::from_bits(MIN_BASE_FEE_BITS),
        };
        let mut to = format!(" {} ", t.to_uri());
        take_code_from_send_box(&mut st, &mut to);
        assert!(to.is_empty());
        assert_eq!(st.pre_unsigned_in, t.to_uri());
        assert_eq!(force_open(&mut st, "presigned_sign"), Some(true));
        assert_eq!(force_open(&mut st, "presigned_sign"), None, "opens once");

        let mut to =
            String::from("xcr:@shop?amount=2&cover=http%3A%2F%2Fshop%3A8080%2Fapi%2Fcover-fee");
        take_code_from_send_box(&mut st, &mut to);
        assert!(to.is_empty());
        assert_eq!(st.open_next, Some("pay_covered_link"));
    }

    #[test]
    fn paying_a_pay_button_reviews_the_websites_choice() {
        let (tx, rx) = mpsc::channel();
        let button = xcr_sdk::checkout::PayButton::standard("@cafe.xcr", "2.50", "Sticker pack");
        let mut snap = unlocked();
        snap.balance = Amount::from_credits(10).unwrap();
        snap.payments.pay_button = Some(xcr_cli::payments::OpenedPayButton {
            button,
            from_host: String::from("shop.example:8080"),
        });
        let st = PaymentsUi {
            open_next: Some("open_pay_button"),
            ..PaymentsUi::default()
        };
        let mut h = harness_with(snap, tx, st);
        h.run();
        drain(&rx);
        h.get_by_label("Pay 2.50 XCR").click();
        h.run();
        assert!(drain(&rx).is_empty(), "paid without a review");
        assert!(h.query_by_label("shop.example:8080").is_some());
        h.get_all_by_label("Pay 2.50 XCR").last().unwrap().click();
        h.run();
        let sent: Vec<UserCommand> = rx.try_iter().collect();
        assert!(
            matches!(
                sent.as_slice(),
                [UserCommand::SendSimplePayment { to, amount_str, memo }]
                    if to == "@cafe" && amount_str.starts_with("2.5") && memo == "Sticker pack"
            ),
            "expected one send of 2.50 XCR to @cafe"
        );
    }

    #[test]
    fn a_dollar_invoice_is_reviewed_with_its_xcr_price_and_limit() {
        let (tx, rx) = mpsc::channel();
        let invoice = xcr_sdk::checkout::LocalCurrencyInvoice {
            recipient: String::from("@cafe.xcr"),
            currency: String::from("USD"),
            fiat_cents: 1_500,
            invoice: None,
            memo: None,
        };
        let link = invoice.to_uri();
        let max = Amount::from_bits(6_120_000);
        let mut snap = unlocked();
        snap.balance = Amount::from_credits(20).unwrap();
        snap.payments.local_quote = Some(xcr_cli::payments::LocalQuote {
            invoice,
            link: link.clone(),
            price_micros: 2_500_000,
            reporters: 3,
            updated_unix: now_unix(),
            xcr_due: Amount::from_credits(6).unwrap(),
            max_xcr: max,
        });
        let mut st = PaymentsUi::default();
        let mut send_box = link.clone();
        take_code_from_send_box(&mut st, &mut send_box);
        assert!(send_box.is_empty());
        let mut h = harness_with(snap, tx, st);
        h.run();
        drain(&rx);
        h.get_by_label("Review payment").click();
        h.run();
        assert!(drain(&rx).is_empty());
        assert!(h.query_by_label("2.50 USD per XCR").is_some());
        h.get_by_label("Pay 15.00 USD").click();
        h.run();
        assert_eq!(
            drain(&rx),
            vec![PaymentsAction::PayLocalCurrency {
                invoice: link,
                max_xcr: max
            }]
        );
    }
}
