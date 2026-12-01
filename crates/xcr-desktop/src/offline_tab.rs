//! "Without a connection" on the Send & Receive tab: take a payment someone made offline, pay
//! offline from money set aside, sign a payment for someone else to send, and pass on someone
//! else's (`docs/OFFLINE.md`).
//!
//! The wallet logic is shared with Credits Mobile (`xcr_cli::offline`). Anything that signs goes
//! through [`review`] first.

use std::path::Path;
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use eframe::egui::{self, RichText};
use xcr_cli::offline::{
    ALLOWANCE_DAY_CHOICES, OFFLINE_RECEIVE_HINT, OfflineAction, OfflineCtx, RELAY_PREFIX,
    ReceivedStatus, RelayStatus, ShowCode, load_on_chain, offline_receive_link,
    parse_offline_recipient, read_relay_code, run,
};
use xcr_sdk::offline_allowance::{
    OFFLINE_CLAIM_WINDOW_SECS, OFFLINE_CLOSE_DELAY_SECS, OFFLINE_PAYMENT_PREFIX,
};
use xcr_sdk::{QrCode, ZeroizingSeed, format_utc_minute, hex_encode, parse_decimal_xcr};
use xcr_types::{Address, Amount, MIN_BASE_FEE_BITS};

use crate::backend::{
    ActiveNetworkMode, SharedUiState, UiSnapshot, UserCommand, mutate_state, read_state,
    seed_rpc_endpoint, set_toast,
};
use crate::review::{self, Review};
use crate::theme_qr::{ThemePalette, draw_qr_code, primary_button};

const FRAME_SECS: f64 = 0.45;
const REFRESH_EVERY: Duration = Duration::from_secs(30);

/// Input boxes and choices on the card.
pub struct OfflineUi {
    loaded_for: Option<(Address, ActiveNetworkMode)>,
    last_refresh: Option<std::time::Instant>,
    incoming: String,
    pay_to: String,
    pay_amount: String,
    aside_amount: String,
    aside_days: usize,
    relay_to: String,
    relay_amount: String,
    pass_on: String,
    qr: Vec<(String, QrCode)>,
    receive_qr: Option<(String, QrCode)>,
    open_next: Option<&'static str>,
}

impl Default for OfflineUi {
    fn default() -> Self {
        Self {
            loaded_for: None,
            last_refresh: None,
            incoming: String::new(),
            pay_to: String::new(),
            pay_amount: String::new(),
            aside_amount: String::new(),
            aside_days: 2,
            relay_to: String::new(),
            relay_amount: String::new(),
            pass_on: String::new(),
            qr: Vec::new(),
            receive_qr: None,
            open_next: None,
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

fn send(cmd_tx: &Sender<UserCommand>, action: OfflineAction) {
    let _ = cmd_tx.send(UserCommand::Offline(action));
}

fn full(a: &Address) -> String {
    format!("xcr1_{}", hex_encode(a.as_bytes()))
}

fn amount_of(s: &str) -> Option<Amount> {
    parse_decimal_xcr(s.trim()).filter(|a| !a.is_zero())
}

/// Runs an offline action on the backend thread and shows the outcome.
pub(crate) fn handle(
    action: OfflineAction,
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
    let node = seed_rpc_endpoint(snap.active_mode);
    let ctx = OfflineCtx {
        seed,
        node,
        dir: app_dir,
        network: network_label(snap.active_mode),
        now_unix: now_unix(),
    };
    let quiet = action.is_background();
    let refresh = action == OfflineAction::Refresh;
    let mut view = snap.offline.clone();
    let res = run(action, &ctx, &mut view);
    if refresh && view.online {
        load_on_chain(node, &mut view);
    }
    mutate_state(state, |st| {
        st.offline = view;
        match res {
            Ok(m) if !m.is_empty() => set_toast(st, m, true),
            Err(e) if !quiet => set_toast(st, e, false),
            _ => {}
        }
    });
}

/// Moves an offline payment or a code to pass on, pasted into the Send box, to this card.
pub fn take_code_from_send_box(st: &mut OfflineUi, send_to: &mut String) {
    let t = send_to.trim();
    if t.starts_with(OFFLINE_PAYMENT_PREFIX) {
        st.incoming = t.to_owned();
        st.open_next = Some("take");
    } else if t.starts_with(RELAY_PREFIX) {
        st.pass_on = t.to_owned();
        st.open_next = Some("pass_on");
    } else {
        return;
    }
    send_to.clear();
}

fn force_open(st: &mut OfflineUi, key: &str) -> Option<bool> {
    (st.open_next == Some(key)).then(|| {
        st.open_next = None;
        true
    })
}

/// A long code as QR codes that change every half second, for a phone's camera.
fn animated_qr(
    ui: &mut egui::Ui,
    pal: &ThemePalette,
    cache: &mut Vec<(String, QrCode)>,
    code: &ShowCode,
) {
    let parts = &code.qr_parts;
    if parts.is_empty() {
        return;
    }
    if cache.len() != parts.len() || cache.first().is_none_or(|(p, _)| *p != parts[0]) {
        *cache = parts
            .iter()
            .filter_map(|p| QrCode::encode_str(p).ok().map(|q| (p.clone(), q)))
            .collect();
    }
    let i = ((ui.input(|i| i.time) / FRAME_SECS) as usize) % cache.len().max(1);
    draw_qr_code(ui, cache.get(i).map(|(_, q)| q), 240.0, pal.border);
    ui.label(
        RichText::new(format!("Code {} of {}", i + 1, cache.len()))
            .small()
            .color(pal.muted),
    );
    ui.ctx()
        .request_repaint_after(Duration::from_secs_f64(FRAME_SECS / 2.0));
}

/// Draws the card at the end of the Send & Receive tab.
pub fn render(
    ui: &mut egui::Ui,
    snap: &UiSnapshot,
    pal: &ThemePalette,
    st: &mut OfflineUi,
    cmd_tx: &Sender<UserCommand>,
) {
    if !snap.initialized || snap.locked {
        return;
    }
    let here = (snap.pocket_address, snap.active_mode);
    if st.loaded_for != Some(here) || st.last_refresh.is_none_or(|t| t.elapsed() >= REFRESH_EVERY) {
        st.loaded_for = Some(here);
        st.last_refresh = Some(std::time::Instant::now());
        send(cmd_tx, OfflineAction::Refresh);
    }
    ui.add_space(4.0);
    ui.label(
        RichText::new("Without a connection")
            .size(17.0)
            .strong()
            .color(pal.text),
    );
    pal.card_frame(16, 8).show(ui, |ui| {
        ui.set_min_width(ui.available_width());
        ui.label(
            RichText::new("📴 Offline and relayed payments")
                .size(15.0)
                .strong(),
        );
        ui.label(
            RichText::new(
                "Take a payment someone made with no internet, pay the same way from money set \
                 aside, or send through someone who has a connection. Everything is signed in \
                 full, so nobody passing a payment on can change it.",
            )
            .small()
            .color(pal.muted),
        );
        if snap.offline.book_unreadable {
            ui.label(
                RichText::new(
                    "This computer's record of offline payments can't be read, so it won't pay \
                     or take payments offline (it could sign the same money twice).",
                )
                .color(pal.red),
            );
        }
        let take_open = force_open(st, "take");
        egui::CollapsingHeader::new("Take a payment made offline")
            .open(take_open)
            .show(ui, |ui| take_payment(ui, snap, pal, st, cmd_tx));
        egui::CollapsingHeader::new("Pay offline from money set aside")
            .show(ui, |ui| pay_offline(ui, snap, pal, st));
        egui::CollapsingHeader::new("Send later, through someone else")
            .show(ui, |ui| send_later(ui, snap, pal, st, cmd_tx));
        let pass_open = force_open(st, "pass_on");
        egui::CollapsingHeader::new("Pass on someone's payment")
            .open(pass_open)
            .show(ui, |ui| pass_on(ui, pal, st, cmd_tx));
    });
}

fn take_payment(
    ui: &mut egui::Ui,
    snap: &UiSnapshot,
    pal: &ThemePalette,
    st: &mut OfflineUi,
    cmd_tx: &Sender<UserCommand>,
) {
    let v = &snap.offline;
    ui.label(RichText::new(OFFLINE_RECEIVE_HINT).small().color(pal.muted));
    let link = offline_receive_link(&snap.pocket_address, None);
    if st.receive_qr.as_ref().is_none_or(|(p, _)| *p != link) {
        st.receive_qr = QrCode::encode_str(&link).ok().map(|q| (link.clone(), q));
    }
    ui.horizontal(|ui| {
        draw_qr_code(
            ui,
            st.receive_qr.as_ref().map(|(_, q)| q),
            140.0,
            pal.border,
        );
        ui.vertical(|ui| {
            ui.label(RichText::new("Your offline code").strong());
            ui.label(RichText::new(&link).small().monospace().color(pal.muted));
            if ui.button("📋 Copy").clicked() {
                ui.ctx().copy_text(link.clone());
            }
        });
    });
    ui.label("Their payment (xcroffline1_…)");
    ui.add(
        egui::TextEdit::multiline(&mut st.incoming)
            .desired_rows(2)
            .desired_width(f32::INFINITY),
    );
    if primary_button(ui, pal, "Check it", !st.incoming.trim().is_empty()).clicked() {
        send(
            cmd_tx,
            OfflineAction::ReadIncoming {
                text: st.incoming.trim().to_owned(),
            },
        );
    }
    if let Some(r) = &v.incoming {
        pal.well_frame(10, 8).show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.label(
                RichText::new(r.amount.format_symbolic())
                    .size(20.0)
                    .strong(),
            );
            ui.label(
                RichText::new(format!("From {}", full(&r.from)))
                    .small()
                    .monospace(),
            );
            match &r.verdict {
                Ok(()) => {
                    for line in [
                        "✔ Signed by the payer, and nobody changed it".to_owned(),
                        "✔ Pays you".to_owned(),
                        format!(
                            "✔ Fits what they set aside ({}), and your limit",
                            r.allowance_amount.format_symbolic()
                        ),
                        format!(
                            "✔ Can be handed in until {}",
                            format_utc_minute(r.claims_until_unix)
                        ),
                    ] {
                        ui.label(RichText::new(line).color(pal.green));
                    }
                    ui.label(
                        RichText::new(
                            "Not checked offline: that they really set this money aside, and \
                             that they haven't given the same money to someone else. If they \
                             did, you're paid from what's left when their allowance closes.",
                        )
                        .color(pal.gold),
                    );
                    if primary_button(ui, pal, "Accept payment", true).clicked() {
                        send(cmd_tx, OfflineAction::AcceptIncoming);
                        st.incoming.clear();
                    }
                }
                Err(why) => {
                    ui.label(RichText::new(format!("⚠ {why}")).color(pal.red));
                }
            }
            if ui.button("Turn it down").clicked() {
                send(cmd_tx, OfflineAction::DismissIncoming);
                st.incoming.clear();
            }
        });
    }
    if !v.received.is_empty() {
        ui.add_space(4.0);
        ui.label(RichText::new("Received offline").strong());
        for r in &v.received {
            let color = match r.status {
                ReceivedStatus::Paid | ReceivedStatus::SettledAtClose { .. } => pal.green,
                ReceivedStatus::Refused(_) => pal.red,
                ReceivedStatus::Held { .. } => pal.gold,
                ReceivedStatus::Waiting => pal.muted,
            };
            ui.label(format!(
                "{} from {} · {}",
                r.amount.format_symbolic(),
                r.from.short_hex(),
                format_utc_minute(r.made_unix)
            ));
            ui.label(RichText::new(r.status.label()).small().color(color));
        }
        if ui.button("Check now").clicked() {
            send(cmd_tx, OfflineAction::Refresh);
        }
    }
}

fn pay_offline(ui: &mut egui::Ui, snap: &UiSnapshot, pal: &ThemePalette, st: &mut OfflineUi) {
    let v = &snap.offline;
    let now = now_unix();
    if let Some(code) = &v.outgoing {
        pal.well_frame(10, 8).show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.label(RichText::new("Show this to their phone").strong());
            animated_qr(ui, pal, &mut st.qr, code);
            ui.label(format!(
                "{} to {}",
                code.amount.format_symbolic(),
                code.to.short_hex()
            ));
            ui.horizontal(|ui| {
                if ui.button("📋 Copy as text").clicked() {
                    ui.ctx().copy_text(code.text.clone());
                }
            });
        });
    }
    ui.label(
        RichText::new(format!(
            "Ready to pay offline: {}. Pay only from the device that set the money aside.",
            v.can_spend_offline(now).format_symbolic()
        ))
        .strong(),
    );
    for a in &v.allowances {
        let line = if a.known_here {
            format!(
                "{} of {} left · pays until {} · the rest comes back from {}",
                a.left().format_symbolic(),
                a.amount.format_symbolic(),
                format_utc_minute(a.pay_until_unix),
                format_utc_minute(a.returns_from_unix)
            )
        } else {
            format!(
                "{} set aside on another device · comes back from {}",
                a.amount.format_symbolic(),
                format_utc_minute(a.returns_from_unix)
            )
        };
        ui.label(RichText::new(line).small());
        if a.on_chain.as_ref().is_some_and(|c| c.double_spent) {
            ui.label(
                RichText::new("⚠ Payments from it were signed twice.")
                    .small()
                    .color(pal.red),
            );
        }
    }
    ui.label("Their offline code or full address");
    ui.text_edit_singleline(&mut st.pay_to);
    ui.label("Amount (XCR)");
    ui.text_edit_singleline(&mut st.pay_amount);
    let parsed = parse_offline_recipient(&st.pay_to);
    if let (Err(e), false) = (&parsed, st.pay_to.trim().is_empty()) {
        ui.label(RichText::new(e).small().color(pal.red));
    }
    let ready = parsed.is_ok() && amount_of(&st.pay_amount).is_some();
    if primary_button(ui, pal, "Review payment", ready).clicked()
        && let (Ok((to, _)), Some(amount)) = (&parsed, amount_of(&st.pay_amount))
    {
        review::request(
            ui.ctx(),
            Review::new(
                "You're paying offline",
                format!("Pay {}", amount.format_symbolic()),
                UserCommand::Offline(OfflineAction::MakePayment {
                    to: st.pay_to.trim().to_owned(),
                    amount,
                }),
            )
            .hero(format!("−{}", amount.format_symbolic()))
            .address("To", full(to))
            .line("From", "Money set aside for offline payments")
            .warn("This can't be undone. They get the money when either side is next online."),
        );
        st.pay_amount.clear();
    }
    ui.separator();
    ui.label("Set money aside (needs a connection)");
    ui.horizontal(|ui| {
        ui.text_edit_singleline(&mut st.aside_amount);
        egui::ComboBox::from_id_salt("offline_days")
            .selected_text(format!("{} days", ALLOWANCE_DAY_CHOICES[st.aside_days]))
            .show_ui(ui, |ui| {
                for (i, d) in ALLOWANCE_DAY_CHOICES.iter().enumerate() {
                    ui.selectable_value(&mut st.aside_days, i, format!("{d} days"));
                }
            });
    });
    let cap = v.network_cap;
    let amt = amount_of(&st.aside_amount).filter(|a| cap.is_zero() || *a <= cap);
    if primary_button(ui, pal, "Review", amt.is_some()).clicked()
        && let Some(amount) = amt
    {
        let days = ALLOWANCE_DAY_CHOICES[st.aside_days];
        let until = now + days * 86_400;
        review::request(
            ui.ctx(),
            Review::new(
                "You're setting money aside to pay offline",
                format!("Set aside {}", amount.format_symbolic()),
                UserCommand::Offline(OfflineAction::SetAside { amount, days }),
            )
            .hero(amount.format_symbolic())
            .line("Pay offline until", format_utc_minute(until))
            .line(
                "Anything unspent comes back from",
                format_utc_minute(until + OFFLINE_CLAIM_WINDOW_SECS + OFFLINE_CLOSE_DELAY_SECS),
            )
            .line("Network fee", Amount::from_bits(MIN_BASE_FEE_BITS).format_symbolic())
            .warn("Until then it can only be spent by offline payments; nobody can take it back early, not even you."),
        );
        st.aside_amount.clear();
    }
    if !cap.is_zero() {
        ui.label(
            RichText::new(format!("At most {} at a time.", cap.format_symbolic()))
                .small()
                .color(pal.muted),
        );
    }
}

fn send_later(
    ui: &mut egui::Ui,
    snap: &UiSnapshot,
    pal: &ThemePalette,
    st: &mut OfflineUi,
    cmd_tx: &Sender<UserCommand>,
) {
    let v = &snap.offline;
    if let Some(code) = &v.relay_code {
        pal.well_frame(10, 8).show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.label(RichText::new("Hand this over").strong());
            animated_qr(ui, pal, &mut st.qr, code);
            ui.horizontal(|ui| {
                if ui.button("📋 Copy code").clicked() {
                    ui.ctx().copy_text(code.text.clone());
                }
                if ui
                    .button(format!("📋 Copy as {} text messages", code.sms_parts.len()))
                    .clicked()
                {
                    ui.ctx().copy_text(code.sms_parts.join("\n"));
                    send(
                        cmd_tx,
                        OfflineAction::MarkHandedOver {
                            tx_id: code.id,
                            via: "text message".into(),
                        },
                    );
                }
                if ui.button("Done").clicked() {
                    send(cmd_tx, OfflineAction::DismissRelayCode);
                }
            });
        });
    }
    ui.label("Their full address");
    ui.text_edit_singleline(&mut st.relay_to);
    ui.label("Amount (XCR)");
    ui.text_edit_singleline(&mut st.relay_amount);
    let parsed = parse_offline_recipient(&st.relay_to);
    let ready = parsed.is_ok() && amount_of(&st.relay_amount).is_some();
    if primary_button(ui, pal, "Review", ready).clicked()
        && let (Ok((to, _)), Some(amount)) = (&parsed, amount_of(&st.relay_amount))
    {
        review::request(
            ui.ctx(),
            Review::new(
                "You're signing a payment to send later",
                format!("Sign {}", amount.format_symbolic()),
                UserCommand::Offline(OfflineAction::SignForRelay {
                    to: st.relay_to.trim().to_owned(),
                    amount,
                }),
            )
            .hero(format!("−{}", amount.format_symbolic()))
            .address("To", full(to))
            .line("Network fee", Amount::from_bits(MIN_BASE_FEE_BITS).format_symbolic())
            .warn("Whoever holds the code can send it, once, and only to this address. Until it settles you can cancel it while online."),
        );
        st.relay_amount.clear();
    }
    for o in &v.outbox {
        let color = match o.status {
            RelayStatus::Settled => pal.green,
            RelayStatus::Refused(_) => pal.red,
            RelayStatus::Cancelled => pal.muted,
            RelayStatus::Waiting => pal.gold,
        };
        ui.horizontal_wrapped(|ui| {
            ui.label(format!(
                "{} to {}",
                o.amount.format_symbolic(),
                o.to.short_hex()
            ));
            ui.label(RichText::new(o.status.label()).color(color));
            if !o.via.is_empty() {
                ui.label(
                    RichText::new(format!("(by {})", o.via))
                        .small()
                        .color(pal.muted),
                );
            }
            if o.status == RelayStatus::Waiting {
                if ui.small_button("Show code").clicked() {
                    send(cmd_tx, OfflineAction::ShowRelayCode { tx_id: o.tx_id });
                }
                if snap.node_online {
                    if ui.small_button("Send it now").clicked() {
                        send(cmd_tx, OfflineAction::SendNow { tx_id: o.tx_id });
                    }
                    if ui.small_button("Cancel").clicked() {
                        review::request(
                            ui.ctx(),
                            Review::new(
                                "You're cancelling a payment waiting to be sent",
                                "Cancel it",
                                UserCommand::Offline(OfflineAction::CancelRelayed {
                                    tx_id: o.tx_id,
                                }),
                            )
                            .line("Payment", o.amount.format_symbolic())
                            .line(
                                "Network fee",
                                Amount::from_bits(MIN_BASE_FEE_BITS).format_symbolic(),
                            )
                            .warn(
                                "If someone passes it on first, it settles and can't be cancelled.",
                            ),
                        );
                    }
                }
            }
        });
    }
}

fn pass_on(
    ui: &mut egui::Ui,
    pal: &ThemePalette,
    st: &mut OfflineUi,
    cmd_tx: &Sender<UserCommand>,
) {
    ui.label(
        RichText::new(
            "Someone without a connection gave you a payment code? Pass it on for them. It pays \
             only who it says, you can't change it, and it costs you nothing.",
        )
        .small()
        .color(pal.muted),
    );
    ui.add(
        egui::TextEdit::multiline(&mut st.pass_on)
            .desired_rows(2)
            .desired_width(f32::INFINITY),
    );
    if st.pass_on.trim().is_empty() {
        return;
    }
    match read_relay_code(&st.pass_on) {
        Ok(r) => {
            ui.label(RichText::new(format!("✔ {}", r.summary)).color(pal.green));
            if primary_button(ui, pal, "Pass it on", true).clicked() {
                send(
                    cmd_tx,
                    OfflineAction::PassOn {
                        code: st.pass_on.trim().to_owned(),
                    },
                );
                st.pass_on.clear();
            }
        }
        Err(e) => {
            ui.label(RichText::new(format!("⚠ {e}")).color(pal.red));
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc;

    use egui_kittest::Harness;
    use egui_kittest::kittest::Queryable;
    use xcr_cli::offline::IncomingReview;

    use super::*;

    fn harness(snap: UiSnapshot, tx: Sender<UserCommand>, mut st: OfflineUi) -> Harness<'static> {
        let pal = ThemePalette::light();
        let h = Harness::builder()
            .with_size(egui::vec2(900.0, 1400.0))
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

    fn actions(rx: &mpsc::Receiver<UserCommand>) -> Vec<OfflineAction> {
        rx.try_iter()
            .filter_map(|c| match c {
                UserCommand::Offline(a) => Some(a),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn a_pasted_offline_payment_opens_its_card_and_shows_what_cannot_be_checked() {
        let (tx, rx) = mpsc::channel();
        let mut snap = UiSnapshot {
            initialized: true,
            ..UiSnapshot::default()
        };
        snap.offline.incoming = Some(IncomingReview {
            text: "xcroffline1_x".into(),
            from: Address::from_bytes([0x7c; 32]),
            amount: Amount::from_credits(3).unwrap(),
            allowance_amount: Amount::from_credits(20).unwrap(),
            pay_until_unix: 1_900_000_000,
            claims_until_unix: 1_900_604_800,
            verdict: Ok(()),
        });
        let mut st = OfflineUi::default();
        let mut send_box = String::from("xcroffline1_abc");
        take_code_from_send_box(&mut st, &mut send_box);
        assert!(send_box.is_empty());
        let mut h = harness(snap, tx, st);
        h.run();
        assert!(h.query_by_label_contains("Not checked offline").is_some());
        h.get_by_label("Accept payment").click();
        h.run();
        let a = actions(&rx);
        assert!(a.contains(&OfflineAction::Refresh));
        assert!(a.contains(&OfflineAction::AcceptIncoming));
    }

    #[test]
    fn passing_on_a_code_that_does_not_check_out_is_refused_before_sending() {
        let (tx, rx) = mpsc::channel();
        let snap = UiSnapshot {
            initialized: true,
            ..UiSnapshot::default()
        };
        let mut st = OfflineUi::default();
        let mut send_box = format!("{RELAY_PREFIX}AAAA");
        take_code_from_send_box(&mut st, &mut send_box);
        let mut h = harness(snap, tx, st);
        h.run();
        assert!(h.query_by_label_contains("damaged").is_some());
        assert!(h.query_by_label("Pass it on").is_none());
        assert!(
            !actions(&rx)
                .iter()
                .any(|a| matches!(a, OfflineAction::PassOn { .. }))
        );
    }
}
