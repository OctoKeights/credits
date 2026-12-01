//! Pay (`docs/DESIGN.md` §7): Send (XCR, other tokens, drops, pending payments), Receive (QR,
//! address, @handle, claiming), Request (invoices priced in dollars or euros, pay buttons) and
//! More (pre-signed transfers on their payment lanes, limited keys, covered fees).

use eframe::egui;
use xcr_types::Amount;
use xcr_ui::{AmountInput, Avatar, Icon, ListRow, TextField, TextRole, space};

use crate::backend::UserCommand;
use crate::backend::cancellable::CancellableCommand;
use crate::cancellable_ui::{self, CancellableUi};
use crate::kit;
use crate::nav::{PAY_SEGMENTS, Screen};
use crate::payments_tab::{self, PaymentsUi};
use crate::review::{self, Review};
use crate::shell::Cx;
use crate::wallet_tab::WalletTabUiState;

pub struct PayUi {
    pub segment: usize,
    send_to: String,
    send_amount: String,
    send_memo: String,
    handle_input: String,
    gift_amount: String,
    gift_claims: u16,
    claims_text: String,
    redeem_input: String,
    qr_cache: Option<(String, xcr_sdk::QrCode)>,
    pub payments: PaymentsUi,
    pub cancellable: CancellableUi,
    pub token: WalletTabUiState,
    /// Offline payments: codes pasted here open them on Node.
    pub offline: crate::offline_tab::OfflineUi,
    pub merchant: crate::merchant_tab::MerchantUi,
}

impl Default for PayUi {
    fn default() -> Self {
        Self {
            segment: 0,
            send_to: String::new(),
            send_amount: String::new(),
            send_memo: String::new(),
            handle_input: String::from("@"),
            gift_amount: String::from("1.00"),
            gift_claims: 1,
            claims_text: String::from("1"),
            redeem_input: String::new(),
            qr_cache: None,
            payments: PaymentsUi::default(),
            cancellable: CancellableUi::default(),
            token: WalletTabUiState::default(),
            offline: Default::default(),
            merchant: Default::default(),
        }
    }
}

pub fn show(ui: &mut egui::Ui, cx: &mut Cx, st: &mut PayUi) {
    let th = cx.th;
    kit::page_header(ui, &th, "Pay", Screen::Pay.blurb(), |_| {});
    // A code pasted into the Send box (a pre-signed transfer, an invoice, a pay button…) goes
    // to the place that handles it.
    if let Some(seg) = payments_tab::take_code_from_send_box(&mut st.payments, &mut st.send_to) {
        st.segment = seg;
    }
    if !st.send_to.is_empty() {
        crate::merchant_tab::take_code_from_send_box(&mut st.merchant, &mut st.send_to);
        if st.send_to.is_empty() {
            st.segment = 2;
        }
    }
    if !st.send_to.is_empty() {
        crate::offline_tab::take_code_from_send_box(&mut st.offline, &mut st.send_to);
        if st.send_to.is_empty() {
            cx.go = Some(crate::nav::Target::screen(Screen::Node));
        }
    }
    kit::segments(ui, &th, &mut st.segment, &PAY_SEGMENTS);
    ui.add_space(space::MD);
    match st.segment {
        0 => kit::split_ratio(
            ui,
            0.58,
            &mut (&mut *cx, &mut *st),
            |ui, (cx, st)| {
                send_card(ui, cx, st);
                crate::wallet_tab::token_send_card(ui, cx, &mut st.token);
            },
            |ui, (cx, st)| {
                cancellable_ui::render(ui, cx, &mut st.cancellable);
                drop_card(ui, cx, st);
            },
        ),
        1 => kit::split(
            ui,
            &mut (&mut *cx, &mut *st),
            |ui, (cx, st)| receive_card(ui, cx, st),
            |ui, (cx, st)| {
                handle_card(ui, cx, st);
                claim_card(ui, cx, st);
            },
        ),
        2 => {
            payments_tab::render_requests(ui, cx, &mut st.payments);
            crate::merchant_tab::render(ui, cx.snap, &cx.th.pal, &mut st.merchant, cx.host.cmd_tx);
        }
        _ => payments_tab::render_more(ui, cx, &mut st.payments),
    }
}

// ---------------------------------------------------------------------------------------------
// Send
// ---------------------------------------------------------------------------------------------

fn send_card(ui: &mut egui::Ui, cx: &mut Cx, st: &mut PayUi) {
    let th = cx.th;
    let snap = cx.snap;
    kit::card(ui, &th, "Send XCR", |ui| {
        kit::form(ui, |ui| {
            // The recipient is checked as it's typed; the button says what's missing.
            let parsed = xcr_sdk::parse_recipient(&st.send_to);
            let kind = match &parsed {
                Ok(p) => Some(match p.recipient {
                    xcr_sdk::Recipient::Pocket(_) => "Public address",
                    xcr_sdk::Recipient::Handle(_) => "Handle",
                    _ => "Private address",
                }),
                Err(_) => None,
            };
            let err = match &parsed {
                Err(e) if !st.send_to.trim().is_empty() => Some(e.to_string()),
                _ => None,
            };
            let helper = match kind {
                Some("Handle") => {
                    "An @handle: free if it's one of today's first 3 sends, private otherwise."
                }
                Some("Public address") => "A public address.",
                Some(_) => "A private address: nobody else sees who you paid.",
                None => "An @handle, an xcr1_ address or a payment request. Paste, or type it.",
            };
            let to_resp = TextField::new("To", &mut st.send_to)
                .hint("@handle, xcr1_ address or payment request")
                .helper(helper)
                .error(err.as_deref())
                .mono()
                .show(ui, &th);
            // Checked contacts and look-alike warnings (wallet safeguards).
            crate::safety_tab::send_extras(ui, snap, &th.pal, cx.host.cmd_tx, &mut st.send_to);
            ui.add_space(space::SM);

            let fee = Amount::from_bits(xcr_types::MIN_BASE_FEE_BITS);
            let avail = snap.available_wallet_balance();
            // A payment request's amount wins, as the send itself does.
            let requested = parsed.as_ref().ok().and_then(|p| p.amount);
            if let Some(a) = requested {
                st.send_amount = a.to_decimal_string();
            }
            let amount = requested
                .or_else(|| xcr_sdk::parse_decimal_xcr(st.send_amount.trim()))
                .filter(|a| !a.is_zero());
            let too_much = amount.is_some_and(|a| a.saturating_add(fee) > avail);
            let available = format!("Available: {}", snap.display_amount(avail));
            let over = format!(
                "That's more than the {} you have",
                snap.display_amount(avail)
            );
            let amt = AmountInput::new("Amount", &mut st.send_amount, "XCR")
                .max()
                .available(&available)
                .error(too_much.then_some(over.as_str()))
                .show(ui, &th);
            if amt.max_clicked {
                st.send_amount = avail
                    .checked_sub(fee)
                    .unwrap_or(Amount::ZERO)
                    .to_decimal_string();
            }
            ui.add_space(space::SM);
            let memo_resp = TextField::new("Note (optional)", &mut st.send_memo)
                .hint("Only the recipient can read it")
                .show(ui, &th);
            ui.add_space(space::MD);

            let blocked = if st.send_to.trim().is_empty() {
                Some("Enter a recipient")
            } else if kind.is_none() {
                Some("Check the address")
            } else if amount.is_none() {
                Some("Enter an amount")
            } else if too_much {
                Some("Not enough XCR available")
            } else {
                None
            };
            let clicked = xcr_ui::Button::primary("Review payment")
                .blocked(blocked)
                .full_width()
                .show(ui, &th)
                .clicked();
            let enter =
                (to_resp.lost_focus() || amt.response.lost_focus() || memo_resp.lost_focus())
                    && ui.input(|i| i.key_pressed(egui::Key::Enter));
            if (clicked || enter)
                && blocked.is_none()
                && let (Some(kind), Some(amount)) = (kind, amount)
            {
                request_send_review(ui.ctx(), cx, st, kind, amount);
            }
            ui.add_space(space::XS);
            kit::note(
                ui,
                &th,
                "Your first 3 sends each day settle in about 200 ms with no fee.",
            );
        });
    });
}

fn request_send_review(ctx: &egui::Context, cx: &Cx, st: &PayUi, kind: &str, amount: Amount) {
    let snap = cx.snap;
    let fee = Amount::from_bits(xcr_types::MIN_BASE_FEE_BITS);
    let to = st.send_to.trim().to_owned();
    let memo = st.send_memo.trim().to_owned();
    let shown = amount.format_display();
    let is_handle = to.starts_with('@');
    let who = if is_handle {
        to.clone()
    } else {
        String::from("this address")
    };
    let first = !snap
        .cancellable
        .known_recipients
        .contains(&xcr_cli::cancellable::recipient_key(&to));
    let mut r = Review::new(
        "You're sending",
        format!("Send {shown}"),
        UserCommand::SendSimplePayment {
            to: to.clone(),
            amount_str: amount.to_decimal_string(),
            memo: memo.clone(),
        },
    )
    .summary(format!("You send {shown} to {who}."))
    .detail(format!("They receive {shown}."))
    .hero(shown.clone())
    .address("To", to.clone())
    .first_time(first)
    .line("Type", kind)
    .line("Network fee (at most)", fee.format_display())
    .line(
        "Total (at most)",
        amount.saturating_add(fee).format_display(),
    );
    if is_handle {
        r = r.recipient(to.clone());
    }
    // Look-alike and first-payment checks from the wallet safeguards.
    r = crate::safety_tab::annotate_review(r, snap, &to, amount);
    if !memo.is_empty() {
        r = r.line("Note", memo);
    }
    let r = match cancellable_ui::window_option(snap, &to, amount) {
        // Public addresses and @handles can take a cancel window.
        Some((on, why)) => r.cancel_window(on, why, move |window_secs| {
            UserCommand::Cancellable(CancellableCommand::Send {
                to: to.clone(),
                amount_str: amount.to_decimal_string(),
                window_secs,
            })
        }),
        None => r.warn("Payments to a private address can't be undone."),
    };
    review::request(ctx, r);
}

fn drop_card(ui: &mut egui::Ui, cx: &mut Cx, st: &mut PayUi) {
    let th = cx.th;
    let snap = cx.snap;
    kit::card(ui, &th, "Send a drop", |ui| {
        kit::para(
            ui,
            &th,
            "A link anyone can claim XCR from, even before they install Credits. It expires in 7 days.",
        );
        ui.add_space(space::SM);
        kit::columns(ui, 2, |c| {
            TextField::new("Amount each", &mut st.gift_amount)
                .hint("1.00")
                .show(&mut c[0], &th);
            let bad = !matches!(st.claims_text.trim().parse::<u16>(), Ok(1..=50));
            TextField::new("Number of claims", &mut st.claims_text)
                .hint("1")
                .error(bad.then_some("From 1 to 50"))
                .show(&mut c[1], &th);
        });
        ui.add_space(space::SM);
        let each = xcr_sdk::parse_decimal_xcr(st.gift_amount.trim()).filter(|a| !a.is_zero());
        st.gift_claims = st.claims_text.trim().parse::<u16>().unwrap_or(0);
        let n = u64::from(st.gift_claims);
        let total = each.map(|e| Amount::from_bits(e.bits().saturating_mul(n)));
        let blocked = match total {
            _ if !(1..=50).contains(&st.gift_claims) => Some("Enter how many can claim"),
            None => Some("Enter an amount"),
            Some(t) if t > snap.available_wallet_balance() => Some("Not enough XCR available"),
            _ => None,
        };
        let label = match total {
            Some(t) => format!("Create link for {}", t.format_display()),
            None => String::from("Create link"),
        };
        if xcr_ui::Button::secondary(&label)
            .icon(Icon::Link)
            .blocked(blocked)
            .full_width()
            .show(ui, &th)
            .clicked()
            && let (Some(each), Some(total)) = (each, total)
        {
            review::request(
                ui.ctx(),
                Review::new(
                    "You're creating a drop",
                    format!("Create link for {}", total.format_display()),
                    UserCommand::CreateDrop {
                        each_amount_str: st.gift_amount.clone(),
                        claims: st.gift_claims,
                    },
                )
                .summary(format!(
                    "You put {} into a link that {n} {} can claim.",
                    total.format_display(),
                    if n == 1 { "person" } else { "people" }
                ))
                .hero(total.format_display())
                .line("Each claim", each.format_display())
                .line("Number of claims", n.to_string())
                .line("Link expires", "In 7 days")
                .warn(
                    "Anyone who has the link can claim it. Share it only with the people it's for.",
                ),
            );
        }
        if !snap.latest_drop.is_empty() {
            ui.add_space(space::SM);
            kit::copy_field(ui, &th, "Your latest drop", &snap.latest_drop, true);
        }
    });
}

// ---------------------------------------------------------------------------------------------
// Receive
// ---------------------------------------------------------------------------------------------

/// The address people pay: the full `xcr1_` address.
pub fn full_address(snap: &crate::backend::UiSnapshot) -> String {
    if snap.full_address_hex.is_empty() {
        snap.short_address.clone()
    } else {
        format!("xcr1_{}", snap.full_address_hex)
    }
}

fn receive_card(ui: &mut egui::Ui, cx: &mut Cx, st: &mut PayUi) {
    let th = cx.th;
    let pal = th.pal;
    let snap = cx.snap;
    let address = full_address(snap);
    let target = if snap.claimed_handle.is_empty() {
        address.clone()
    } else {
        snap.claimed_handle.clone()
    };
    let qr_text = format!("xcr:{target}");
    if st.qr_cache.as_ref().map(|(s, _)| s) != Some(&qr_text) {
        st.qr_cache = xcr_sdk::QrCode::encode_str(&qr_text)
            .ok()
            .map(|c| (qr_text.clone(), c));
    }
    kit::card(ui, &th, "Receive XCR", |ui| {
        ui.vertical_centered(|ui| {
            xcr_ui::qr(
                ui,
                st.qr_cache.as_ref().map(|(_, c)| c),
                200.0,
                pal.border,
                xcr_ui::radius::CARD,
            );
            ui.add_space(space::XS);
            if !snap.claimed_handle.is_empty() {
                ui.label(
                    TextRole::Headline
                        .text(&snap.claimed_handle)
                        .color(pal.text),
                );
            }
        });
        ui.add_space(space::SM);
        ui.label(TextRole::Caption.text("Your address").color(pal.text_muted));
        xcr_ui::address_groups(ui, &pal, &address, 14.0, xcr_ui::radius::CONTROL);
        ui.add_space(space::SM);
        kit::button_row(ui, |ui| {
            if xcr_ui::Button::primary("Copy address")
                .icon(Icon::Copy)
                .compact()
                .show(ui, &th)
                .clicked()
            {
                ui.ctx().copy_text(address.clone());
            }
            if !snap.claimed_handle.is_empty()
                && kit::secondary(ui, &th, Icon::Copy, "Copy @handle").clicked()
            {
                ui.ctx().copy_text(snap.claimed_handle.clone());
            }
            if !snap.stealth_uri.is_empty()
                && kit::secondary(ui, &th, Icon::Hide, "Copy private link")
                    .on_hover_text("A link that hides who paid you from everyone else")
                    .clicked()
            {
                ui.ctx().copy_text(snap.stealth_uri.clone());
            }
        });
    });
}

fn handle_card(ui: &mut egui::Ui, cx: &mut Cx, st: &mut PayUi) {
    let th = cx.th;
    let snap = cx.snap;
    kit::card(ui, &th, "Your @handle", |ui| {
        if !snap.claimed_handle.is_empty() {
            ListRow::new(&snap.claimed_handle)
                .avatar(Avatar::Person(snap.claimed_handle.clone()))
                .subtitle("People can pay you at this name")
                .static_row()
                .show(ui, &th);
            return;
        }
        kit::para(
            ui,
            &th,
            "A name like @alice.xcr that people can pay instead of a long address.",
        );
        ui.add_space(space::SM);
        let normal = xcr_sdk::normalize_xcr_handle(&st.handle_input);
        let err = (st.handle_input.trim().len() > 1 && normal.is_none())
            .then_some("Use letters, numbers and dashes, like @alice.xcr");
        let resp = TextField::new("Handle", &mut st.handle_input)
            .hint("@alice.xcr")
            .error(err)
            .show(ui, &th);
        ui.add_space(space::SM);
        let fee = normal
            .as_ref()
            .map(|n| xcr_sdk::registration_fee_for_handle(n));
        let blocked = if normal.is_none() {
            Some("Enter a handle")
        } else if fee.is_some_and(|f| f > snap.available_wallet_balance()) {
            Some("Not enough XCR for the fee")
        } else {
            None
        };
        let enter = resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
        let clicked = xcr_ui::Button::secondary("Claim handle")
            .blocked(blocked)
            .show(ui, &th)
            .clicked();
        if (clicked || enter)
            && blocked.is_none()
            && let (Some(name), Some(fee)) = (normal, fee)
        {
            let shown = xcr_sdk::format_xcr_handle(&name);
            review::request(
                ui.ctx(),
                Review::new(
                    "You're registering a handle",
                    "Register handle",
                    UserCommand::ClaimHandle {
                        handle: st.handle_input.clone(),
                    },
                )
                .summary(format!("You register {shown}."))
                .hero(shown)
                .line("Total (registration fee)", fee.format_display())
                .warn("The fee goes to the network and isn't refunded."),
            );
        }
    });
}

fn claim_card(ui: &mut egui::Ui, cx: &mut Cx, st: &mut PayUi) {
    let th = cx.th;
    kit::card(ui, &th, "Claim a drop or held payment", |ui| {
        kit::para(
            ui,
            &th,
            "Paste the link or claim id someone gave you. The XCR lands in this wallet.",
        );
        ui.add_space(space::SM);
        let resp = TextField::new("Link or claim id", &mut st.redeem_input)
            .hint("xcrdrop1_… or a 64-character id")
            .mono()
            .show(ui, &th);
        ui.add_space(space::SM);
        let blocked = st
            .redeem_input
            .trim()
            .is_empty()
            .then_some("Paste a link or id");
        let enter = resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
        if (xcr_ui::Button::secondary("Claim")
            .icon(Icon::Download)
            .blocked(blocked)
            .show(ui, &th)
            .clicked()
            || enter)
            && blocked.is_none()
        {
            cx.send(UserCommand::RedeemGiftOrHeldPayment {
                code_or_id: st.redeem_input.trim().to_owned(),
            });
        }
    });
}
