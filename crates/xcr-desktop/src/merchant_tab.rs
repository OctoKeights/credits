//! "Receipts, refunds and reserves" on the Send & Receive tab: pay a shop or exchange with an
//! encrypted receipt (travel-rule details and a one-time return address included when wanted),
//! take customers' receipts and refund them privately, and check an exchange's proof of
//! reserves.
//!
//! The wallet logic is shared with Credits Mobile, `xcr-cli` and `xcr-gateway`
//! (`xcr_cli::merchant`). Anything that moves money goes through [`review`] first.

use std::path::Path;
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use eframe::egui::{self, RichText};
use xcr_cli::merchant::{MerchantAction, MerchantCtx, ReceiptLink, read_receipt_link, run};
use xcr_sdk::payment_receipts::{
    NATIONAL_ID_TYPES, RECEIPT_PREFIX, TravelRuleData, TravelRuleParty,
};
use xcr_sdk::reserves::{RESERVES_ENTRY_PREFIX, RESERVES_REPORT_PREFIX};
use xcr_sdk::{ZeroizingSeed, format_utc_minute, parse_decimal_xcr};
use xcr_types::{Address, Amount, Hash32, MIN_BASE_FEE_BITS};

use crate::backend::{
    ActiveNetworkMode, SharedUiState, UiSnapshot, UserCommand, mutate_state, read_state,
    seed_rpc_endpoint, set_toast,
};
use crate::review::{self, Review};
use crate::theme_qr::{ThemePalette, primary_button};

/// Input boxes on the receipts, refunds and reserves cards.
#[derive(Default)]
pub struct MerchantUi {
    loaded_for: Option<(Address, ActiveNetworkMode)>,
    open_next: Option<&'static str>,
    pay_to: String,
    pay_amount: String,
    pay_memo: String,
    /// On by default: a receipt with a return address lets the shop refund privately.
    no_return_address: bool,
    travel_rule: bool,
    /// The sender's details, filled from the saved profile when it loads.
    me: TravelRuleParty,
    me_loaded: bool,
    /// The recipient's account at the exchange and their customer number there.
    their_account: String,
    their_customer_id: String,
    /// Sending to someone else's exchange account (not the sender's own).
    someone_else: bool,
    their_family: String,
    their_given: String,
    exchange_name: String,
    accept_code: String,
    refund_amounts: Vec<(Hash32, String)>,
    reserves_source: String,
    reserves_entry: String,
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

fn send(cmd_tx: &Sender<UserCommand>, action: MerchantAction) {
    let _ = cmd_tx.send(UserCommand::Merchant(action));
}

/// Runs an action on the backend thread and shows the outcome.
pub(crate) fn handle(
    action: MerchantAction,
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
    let ctx = MerchantCtx {
        seed,
        node: seed_rpc_endpoint(snap.active_mode),
        dir: app_dir,
        network: network_label(snap.active_mode),
        now_unix: now_unix(),
    };
    let quiet = action.is_background();
    let mut view = snap.merchant.clone();
    let res = run(action, &ctx, &mut view);
    mutate_state(state, |st| {
        st.merchant = view;
        match res {
            Ok(m) if !m.is_empty() => set_toast(st, m, true),
            Err(e) if !quiet => set_toast(st, e, false),
            _ => {}
        }
    });
}

/// Moves a receipt, a reserves entry, or a payment link that asks for a receipt from the Send
/// box to the card that handles it.
pub fn take_code_from_send_box(st: &mut MerchantUi, send_to: &mut String) {
    let t = send_to.trim();
    let (field, key) = if t.starts_with(RECEIPT_PREFIX) {
        (&mut st.accept_code, "receipts")
    } else if t.starts_with(RESERVES_ENTRY_PREFIX) {
        (&mut st.reserves_entry, "reserves")
    } else if t.starts_with(RESERVES_REPORT_PREFIX) || t.ends_with("/api/reserves") {
        (&mut st.reserves_source, "reserves")
    } else if xcr_sdk::payment_receipts::receipt_url(t).is_some() {
        (&mut st.pay_to, "pay_receipt")
    } else {
        return;
    };
    *field = t.to_owned();
    st.open_next = Some(key);
    send_to.clear();
}

fn force_open(st: &mut MerchantUi, key: &str) -> Option<bool> {
    (st.open_next == Some(key)).then(|| {
        st.open_next = None;
        true
    })
}

/// Draws the cards after "More ways to pay".
pub fn render(
    ui: &mut egui::Ui,
    snap: &UiSnapshot,
    pal: &ThemePalette,
    st: &mut MerchantUi,
    cmd_tx: &Sender<UserCommand>,
) {
    if !snap.initialized || snap.locked {
        return;
    }
    let here = (snap.pocket_address, snap.active_mode);
    if st.loaded_for != Some(here) {
        st.loaded_for = Some(here);
        st.me_loaded = false;
        send(cmd_tx, MerchantAction::Refresh);
    }
    if !st.me_loaded
        && let Some(p) = &snap.merchant.travel_profile
    {
        st.me = p.clone();
        st.me_loaded = true;
    }
    ui.add_space(4.0);
    ui.label(
        RichText::new("Receipts, refunds and reserves")
            .size(17.0)
            .strong()
            .color(pal.text),
    );
    pay_with_receipt_card(ui, snap, pal, st, cmd_tx);
    shop_receipts_card(ui, snap, pal, st, cmd_tx);
    reserves_card(ui, snap, pal, st, cmd_tx);
}

// ---------------------------------------------------------------------------------------------
// Paying with a receipt
// ---------------------------------------------------------------------------------------------

fn field(ui: &mut egui::Ui, label: &str, value: &mut String, hint: &str) {
    ui.label(RichText::new(label).small());
    ui.add(
        egui::TextEdit::singleline(value)
            .hint_text(hint)
            .desired_width(f32::INFINITY),
    );
}

fn pay_with_receipt_card(
    ui: &mut egui::Ui,
    snap: &UiSnapshot,
    pal: &ThemePalette,
    st: &mut MerchantUi,
    cmd_tx: &Sender<UserCommand>,
) {
    pal.card_frame(16, 8).show(ui, |ui| {
        ui.set_min_width(ui.available_width());
        ui.label(RichText::new("📄 Pay with a receipt").size(15.0).strong());
        ui.label(
            RichText::new(
                "Your wallet hands the shop or exchange an encrypted receipt, never on chain. It \
                 can carry a one-time return address, so they can refund you without learning \
                 an address you use again, and the travel-rule details exchanges must collect.",
            )
            .small()
            .color(pal.muted),
        );
        if !snap.merchant.receipt_code.is_empty() {
            let code = snap.merchant.receipt_code.clone();
            ui.label(
                RichText::new("Receipt ready: send it to the shop (it's encrypted for them only).")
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
                if ui.button("📋 Copy receipt").clicked() {
                    ui.ctx().copy_text(code.clone());
                }
                if ui.button("Done").clicked() {
                    send(cmd_tx, MerchantAction::DismissReceiptCode);
                }
            });
        }
        egui::CollapsingHeader::new("Pay a shop or exchange")
            .id_salt("pay_receipt")
            .open(force_open(st, "pay_receipt"))
            .show(ui, |ui| pay_form(ui, snap, pal, st, cmd_tx));
    });
}

fn pay_form(
    ui: &mut egui::Ui,
    snap: &UiSnapshot,
    pal: &ThemePalette,
    st: &mut MerchantUi,
    cmd_tx: &Sender<UserCommand>,
) {
    field(
        ui,
        "Payment link or address",
        &mut st.pay_to,
        "xcr:…?receipt=http://… or xcrstealth2_…",
    );
    let to = st.pay_to.trim().to_owned();
    let link: Option<Result<ReceiptLink, String>> =
        (!to.is_empty()).then(|| read_receipt_link(&to));
    if let Some(Err(e)) = &link {
        ui.label(RichText::new(format!("⚠ {e}")).small().color(pal.red));
    }
    let info = link.as_ref().and_then(|l| l.as_ref().ok()).cloned();
    if let Some(i) = &info {
        let mut notes = Vec::new();
        if !i.invoice.is_empty() {
            notes.push(format!("Invoice {}", i.invoice));
        }
        notes.push(match &i.post_to {
            Some(u) => format!("receipt goes to {}", host_of(u)),
            None => String::from("you'll copy the receipt and send it yourself"),
        });
        if i.wants_travel_rule {
            notes.push(String::from("asks for travel-rule details"));
        }
        ui.label(RichText::new(notes.join(" · ")).small().color(pal.muted));
        if i.wants_travel_rule {
            st.travel_rule = true;
        }
        if st.exchange_name.is_empty() && !i.vasp.is_empty() {
            st.exchange_name = i.vasp.clone();
        }
    }
    let fixed = info.as_ref().and_then(|i| i.amount);
    if fixed.is_none() {
        field(ui, "Amount (XCR)", &mut st.pay_amount, "4.95");
    }
    field(ui, "Note (optional)", &mut st.pay_memo, "");
    let mut with_return = !st.no_return_address;
    ui.checkbox(
        &mut with_return,
        "Add a one-time return address, so they can refund me privately",
    );
    st.no_return_address = !with_return;
    let must = info.as_ref().is_some_and(|i| i.wants_travel_rule);
    ui.add_enabled_ui(!must, |ui| {
        ui.checkbox(
            &mut st.travel_rule,
            "Add travel-rule details (sending to an exchange)",
        );
    });
    if st.travel_rule {
        travel_rule_form(ui, snap, pal, st, cmd_tx);
    }

    let amount = fixed
        .or_else(|| parse_decimal_xcr(st.pay_amount.trim()))
        .filter(|a| !a.is_zero());
    let details = st.travel_rule.then(|| travel_rule_data(snap, st));
    let details_err = details
        .as_ref()
        .and_then(|d| d.check().err().map(|e| e.to_string()));
    if let Some(e) = &details_err {
        ui.label(RichText::new(format!("⚠ {e}")).small().color(pal.red));
    }
    let fee = if info.as_ref().is_some_and(|i| i.public_pocket) {
        Amount::ZERO
    } else {
        Amount::from_bits(MIN_BASE_FEE_BITS)
    };
    let (label, can) = match (&info, amount) {
        (None, _) => ("Paste a payment link or address", false),
        (_, None) => ("Enter an amount", false),
        (_, Some(a)) if a.saturating_add(fee) > snap.available_wallet_balance() => {
            ("Not enough XCR available", false)
        }
        _ if details_err.is_some() => ("Complete the travel-rule details", false),
        _ => ("Review payment", true),
    };
    if primary_button(ui, pal, label, can).clicked()
        && let (Some(i), Some(amount)) = (info, amount)
    {
        let mut r = Review::new(
            "You're paying",
            format!("Pay {}", amount.format_display()),
            UserCommand::Merchant(MerchantAction::PayWithReceipt {
                to: to.clone(),
                amount,
                memo: st.pay_memo.trim().to_owned(),
                travel_rule: details.clone().map(Box::new),
                return_address: with_return,
            }),
        )
        .hero(snap.display_amount(amount))
        .address("To", i.recipient.clone())
        .line(
            "Network fee",
            if fee.is_zero() {
                String::from("Free (daily public transfer)")
            } else {
                snap.display_amount(fee)
            },
        )
        .line("Network", network_label(snap.active_mode))
        .line(
            "Receipt",
            match &i.post_to {
                Some(u) => format!("Sent to {}, encrypted", host_of(u)),
                None => String::from("Shown for you to copy"),
            },
        )
        .line(
            "Return address",
            if with_return {
                "Included (one-time)"
            } else {
                "Not included"
            },
        );
        if !i.invoice.is_empty() {
            r = r.line("Invoice", i.invoice.clone());
        }
        if let Some(d) = &details {
            r = r
                .line("Your details", d.originator.display_name())
                .line(
                    "Receiving exchange",
                    if d.beneficiary_vasp.is_empty() {
                        String::from("(not named)")
                    } else {
                        d.beneficiary_vasp.clone()
                    },
                )
                .warn("Your name and details go only to this exchange, inside the encrypted receipt. They're never put on chain.");
        }
        review::request(
            ui.ctx(),
            r.warn("Check the address. Payments can't be undone."),
        );
    }
}

fn host_of(url: &str) -> String {
    url.trim_start_matches("http://")
        .trim_start_matches("https://")
        .split('/')
        .next()
        .unwrap_or(url)
        .to_owned()
}

fn travel_rule_form(
    ui: &mut egui::Ui,
    snap: &UiSnapshot,
    pal: &ThemePalette,
    st: &mut MerchantUi,
    cmd_tx: &Sender<UserCommand>,
) {
    pal.card_frame(10, 6).show(ui, |ui| {
        ui.set_min_width(ui.available_width());
        ui.label(RichText::new("Your details (sender)").strong());
        ui.label(
            RichText::new(
                "Exchanges must record who sends them money. Give your name, plus your town and \
                 country, an id number, or your date and place of birth.",
            )
            .small()
            .color(pal.muted),
        );
        ui.columns(2, |c| {
            field(&mut c[0], "Given names", &mut st.me.secondary_name, "Alice");
            field(&mut c[1], "Family name", &mut st.me.primary_name, "Citizen");
        });
        ui.columns(3, |c| {
            field(&mut c[0], "Street", &mut st.me.street, "");
            field(&mut c[1], "Town", &mut st.me.town, "Hobart");
            field(&mut c[2], "Country (2 letters)", &mut st.me.country, "AU");
        });
        ui.columns(3, |c| {
            field(&mut c[0], "Postcode", &mut st.me.postcode, "");
            field(
                &mut c[1],
                "Date of birth",
                &mut st.me.date_of_birth,
                "1990-04-30",
            );
            field(&mut c[2], "Place of birth", &mut st.me.place_of_birth, "");
        });
        ui.columns(2, |c| {
            c[0].label(RichText::new("Id type").small());
            let current = NATIONAL_ID_TYPES
                .iter()
                .find(|(code, _)| *code == st.me.national_id_type)
                .map(|(_, l)| *l)
                .unwrap_or("None");
            egui::ComboBox::from_id_salt("tr_id_type")
                .selected_text(current)
                .show_ui(&mut c[0], |ui| {
                    ui.selectable_value(&mut st.me.national_id_type, String::new(), "None");
                    for (code, label) in NATIONAL_ID_TYPES {
                        ui.selectable_value(&mut st.me.national_id_type, code.to_owned(), label);
                    }
                });
            field(&mut c[1], "Id number", &mut st.me.national_id, "");
        });
        ui.horizontal(|ui| {
            if ui.button("💾 Remember my details on this device").clicked() {
                let mut me = st.me.clone();
                me.account.clear();
                send(cmd_tx, MerchantAction::SaveTravelProfile(Box::new(me)));
            }
            if snap.merchant.travel_profile.is_some() && ui.button("Forget them").clicked() {
                send(cmd_tx, MerchantAction::ForgetTravelProfile);
                st.me = TravelRuleParty::default();
            }
        });
        ui.separator();
        ui.label(RichText::new("Where it's going (recipient)").strong());
        field(ui, "Exchange", &mut st.exchange_name, "Example Exchange");
        ui.checkbox(
            &mut st.someone_else,
            "It's someone else's account, not mine",
        );
        if st.someone_else {
            ui.columns(2, |c| {
                field(&mut c[0], "Their given names", &mut st.their_given, "");
                field(&mut c[1], "Their family name", &mut st.their_family, "");
            });
        }
        ui.columns(2, |c| {
            field(
                &mut c[0],
                "Account at the exchange",
                &mut st.their_account,
                "EX-88213",
            );
            field(
                &mut c[1],
                "Customer number (if any)",
                &mut st.their_customer_id,
                "",
            );
        });
    });
}

fn travel_rule_data(snap: &UiSnapshot, st: &MerchantUi) -> TravelRuleData {
    let mut originator = st.me.clone();
    originator.legal_person = false;
    originator.account = snap.pocket_address.short_hex();
    let beneficiary = TravelRuleParty {
        primary_name: if st.someone_else {
            st.their_family.clone()
        } else {
            st.me.primary_name.clone()
        },
        secondary_name: if st.someone_else {
            st.their_given.clone()
        } else {
            st.me.secondary_name.clone()
        },
        account: st.their_account.clone(),
        customer_id: st.their_customer_id.clone(),
        ..TravelRuleParty::default()
    };
    let mut d = TravelRuleData {
        originator,
        beneficiary,
        originating_vasp: String::new(),
        beneficiary_vasp: st.exchange_name.clone(),
    };
    d.tidy();
    d
}

// ---------------------------------------------------------------------------------------------
// Shop side
// ---------------------------------------------------------------------------------------------

fn shop_receipts_card(
    ui: &mut egui::Ui,
    snap: &UiSnapshot,
    pal: &ThemePalette,
    st: &mut MerchantUi,
    cmd_tx: &Sender<UserCommand>,
) {
    pal.card_frame(16, 8).show(ui, |ui| {
        ui.set_min_width(ui.available_width());
        ui.label(
            RichText::new("↩ Customers' receipts and refunds")
                .size(15.0)
                .strong(),
        );
        ui.label(
            RichText::new(
                "For shops: take a customer's receipt, read any travel-rule details, and refund \
                 to their one-time return address. You never learn an address they reuse.",
            )
            .small()
            .color(pal.muted),
        );
        egui::CollapsingHeader::new(format!("Receipts ({})", snap.merchant.receipts.len()))
            .id_salt("receipts")
            .open(force_open(st, "receipts"))
            .show(ui, |ui| {
                field(
                    ui,
                    "A customer's receipt",
                    &mut st.accept_code,
                    "xcrreceipt1_…",
                );
                let code = st.accept_code.trim().to_owned();
                let ok = code.starts_with(RECEIPT_PREFIX);
                if primary_button(
                    ui,
                    pal,
                    if ok {
                        "Check and keep receipt"
                    } else {
                        "Paste a receipt"
                    },
                    ok,
                )
                .clicked()
                {
                    send(cmd_tx, MerchantAction::AcceptReceipt { code });
                    st.accept_code.clear();
                }
                for r in &snap.merchant.receipts {
                    receipt_row(ui, snap, pal, st, r);
                }
            });
    });
}

fn receipt_row(
    ui: &mut egui::Ui,
    snap: &UiSnapshot,
    pal: &ThemePalette,
    st: &mut MerchantUi,
    r: &xcr_cli::merchant::ReceiptRow,
) {
    ui.separator();
    ui.label(
        RichText::new(format!(
            "{}  {}",
            snap.display_amount(r.amount),
            if r.invoice.is_empty() {
                "-"
            } else {
                &r.invoice
            }
        ))
        .strong(),
    );
    ui.label(
        RichText::new(format!(
            "{} · from {} · {}",
            format_utc_minute(r.received_unix),
            r.payer,
            if r.confirmed {
                "confirmed on the network"
            } else {
                "match it to the deposit you received"
            }
        ))
        .small()
        .color(pal.muted),
    );
    if !r.travel_rule.is_empty() {
        ui.horizontal(|ui| {
            ui.label(RichText::new(format!("Travel rule: {}", r.travel_rule)).small());
            if ui.small_button("📋 Copy IVMS101").clicked() {
                ui.ctx().copy_text(r.ivms101_json.clone());
            }
        });
    }
    if !r.refunded.is_zero() {
        ui.label(
            RichText::new(format!("Refunded {}", snap.display_amount(r.refunded)))
                .small()
                .color(pal.gold),
        );
    }
    if r.can_refund {
        let idx = match st.refund_amounts.iter().position(|(id, _)| *id == r.id) {
            Some(i) => i,
            None => {
                st.refund_amounts
                    .push((r.id, r.amount.format_display().replace(" XCR", "")));
                st.refund_amounts.len() - 1
            }
        };
        ui.horizontal(|ui| {
            ui.label(RichText::new("Refund (XCR)").small());
            ui.add(egui::TextEdit::singleline(&mut st.refund_amounts[idx].1).desired_width(90.0));
            let amt = parse_decimal_xcr(st.refund_amounts[idx].1.trim())
                .filter(|a| !a.is_zero() && *a <= r.amount);
            if ui
                .add_enabled(amt.is_some(), egui::Button::new("Review refund"))
                .clicked()
                && let Some(amount) = amt
            {
                review::request(
                    ui.ctx(),
                    Review::new(
                        "You're refunding",
                        format!("Refund {}", amount.format_display()),
                        UserCommand::Merchant(MerchantAction::Refund {
                            receipt: r.id,
                            amount,
                        }),
                    )
                    .hero(snap.display_amount(amount))
                    .line(
                        "For",
                        if r.invoice.is_empty() {
                            "-".into()
                        } else {
                            r.invoice.clone()
                        },
                    )
                    .line("Paid", snap.display_amount(r.amount))
                    .line("To", "The customer's one-time return address")
                    .line(
                        "Network fee",
                        snap.display_amount(Amount::from_bits(MIN_BASE_FEE_BITS)),
                    )
                    .warn("A return address takes one refund. Refunds can't be undone."),
                );
            }
        });
    }
}

// ---------------------------------------------------------------------------------------------
// Reserves
// ---------------------------------------------------------------------------------------------

fn reserves_card(
    ui: &mut egui::Ui,
    snap: &UiSnapshot,
    pal: &ThemePalette,
    st: &mut MerchantUi,
    cmd_tx: &Sender<UserCommand>,
) {
    pal.card_frame(16, 8).show(ui, |ui| {
        ui.set_min_width(ui.available_width());
        ui.label(
            RichText::new("🏦 Check an exchange's reserves")
                .size(15.0)
                .strong(),
        );
        ui.label(
            RichText::new(
                "An exchange that holds XCR for you can prove it holds at least what it owes \
                 every customer, without showing anyone's balance. Check its report, and with \
                 your entry, that your own balance is counted.",
            )
            .small()
            .color(pal.muted),
        );
        egui::CollapsingHeader::new("Check a report")
            .id_salt("reserves")
            .open(force_open(st, "reserves"))
            .show(ui, |ui| {
                field(
                    ui,
                    "The exchange's report (web address, file, or the report itself)",
                    &mut st.reserves_source,
                    "http://exchange.example/api/reserves",
                );
                field(
                    ui,
                    "Your entry from the exchange (optional)",
                    &mut st.reserves_entry,
                    "xcrreserve1_…",
                );
                let ok = !st.reserves_source.trim().is_empty();
                if primary_button(
                    ui,
                    pal,
                    if ok {
                        "Check reserves"
                    } else {
                        "Add the report"
                    },
                    ok,
                )
                .clicked()
                {
                    send(
                        cmd_tx,
                        MerchantAction::CheckReserves {
                            report: st.reserves_source.trim().to_owned(),
                            entry: st.reserves_entry.trim().to_owned(),
                        },
                    );
                }
                if let Some(c) = &snap.merchant.reserves {
                    ui.add_space(4.0);
                    ui.label(
                        RichText::new(if c.ok {
                            "✔ Reserves check out"
                        } else {
                            "✖ Don't rely on this report"
                        })
                        .strong()
                        .color(if c.ok { pal.green } else { pal.red }),
                    );
                    ui.label(RichText::new(&c.message).small());
                    ui.label(
                        RichText::new(format!(
                            "{} · made {} · {} entries · held {} then, {} now · pockets {}",
                            c.label,
                            format_utc_minute(c.as_of_unix),
                            c.entries,
                            snap.display_amount(c.asset_total),
                            snap.display_amount(c.asset_total_now),
                            c.addresses.join(", ")
                        ))
                        .small()
                        .color(pal.muted),
                    );
                    if let Some(b) = c.your_balance {
                        ui.label(
                            RichText::new(format!(
                                "Your balance in it: {}",
                                snap.display_amount(b)
                            ))
                            .small(),
                        );
                    }
                    if ui.small_button("Clear").clicked() {
                        send(cmd_tx, MerchantAction::DismissReserves);
                    }
                }
            });
    });
}
