//! The P2P fiat panel. The escrow logic (2-of-3 vaults, tickets, co-signatures, reputation)
//! is shared with the mobile app in [`xcr_cli::swaps`]; this file only draws it.

use eframe::egui::{self, Color32, RichText};
use xcr_types::Hash32;

pub use xcr_cli::swaps::{
    FIAT_OFFER_PREFIX, FIAT_RAILS, encode_fiat_escrow_ticket, encode_pubkey_hex66,
};

use crate::backend::{UiSnapshot, UserCommand};
use crate::kit;
use crate::review::{self, Review};
use crate::shell::Cx;
use crate::theme_qr::ThemePalette;

pub struct P2pFiatUiState {
    pub rail_idx: usize,
    pub offer_xcr_str: String,
    pub offer_fiat_amount_str: String,
    pub lock_buyer_pubkey_hex66: String,
    pub lock_trade_xcr_str: String,
    pub lock_bond_pct: u64,
    pub lock_fiat_memo: String,
    pub import_escrow_ticket: String,
    pub paste_buyer_cosig: String,
}

impl Default for P2pFiatUiState {
    fn default() -> Self {
        Self {
            rail_idx: 0,
            offer_xcr_str: String::from("50.00"),
            offer_fiat_amount_str: String::from("75.00"),
            lock_buyer_pubkey_hex66: String::new(),
            lock_trade_xcr_str: String::from("50.00"),
            lock_bond_pct: 15, // 15% Bisq-style anti-fraud security deposit
            lock_fiat_memo: String::from("AUD PayID — Ref #XCR"),
            import_escrow_ticket: String::new(),
            paste_buyer_cosig: String::new(),
        }
    }
}

pub fn render_p2p_fiat_subtab(ui: &mut egui::Ui, cx: &Cx, f_ui: &mut P2pFiatUiState) {
    let (snap, cmd_tx, pal) = (cx.snap, cx.host.cmd_tx, &cx.th.pal);
    cash_steps(ui, cx);
    let my_pk_hex = snap
        .pocket_pubkey
        .as_ref()
        .map(encode_pubkey_hex66)
        .unwrap_or_default();

    if kit::wide(ui) {
        kit::columns(ui, 2, |cols| {
            render_p2p_fiat_left_card(&mut cols[0], snap, f_ui, cmd_tx, pal, &my_pk_hex);
            render_p2p_fiat_right_card(&mut cols[1], snap, f_ui, pal);
        });
    } else {
        render_p2p_fiat_left_card(ui, snap, f_ui, cmd_tx, pal, &my_pk_hex);
        render_p2p_fiat_right_card(ui, snap, f_ui, pal);
    }
}

fn render_p2p_fiat_left_card(
    ui: &mut egui::Ui,
    snap: &UiSnapshot,
    f_ui: &mut P2pFiatUiState,
    cmd_tx: &std::sync::mpsc::Sender<UserCommand>,
    pal: &ThemePalette,
    my_pk_hex: &str,
) {
    let pf = &snap.p2p_fiat;
    kit::card(ui, &kit::theme(pal), "Buy or sell for cash", |ui| {
        ui.horizontal_wrapped(|ui| {
            ui.label(
                RichText::new(format!(
                    "{} Trades (Cap: {} XCR)",
                    pf.my_completed_trades,
                    pf.max_trade_limit_xcr()
                ))
                .small()
                .color(pal.gold),
            );
        });
        ui.label(
            RichText::new(
                "Trade XCR for a bank transfer (PayID, Zelle, SEPA, Faster Payments, Revolut) directly with another person. The XCR waits in a shared lock until the seller confirms the money arrived.",
            )
            .small()
            .color(pal.muted),
        );
        ui.add_space(6.0);

        let rail = FIAT_RAILS[f_ui.rail_idx.min(FIAT_RAILS.len() - 1)];
        egui::ComboBox::from_id_salt("p2p_fiat_rail_combo")
            .width(ui.available_width())
            .selected_text(rail.1)
            .show_ui(ui, |ui| {
                for (idx, (_, label)) in FIAT_RAILS.iter().enumerate() {
                    ui.selectable_value(&mut f_ui.rail_idx, idx, *label);
                }
            });

        ui.add_space(4.0);
        ui.columns(2, |cols| {
            cols[0].label("XCR Amount:");
            cols[0].add(
                egui::TextEdit::singleline(&mut f_ui.offer_xcr_str)
                    .margin(egui::Margin::symmetric(8, 7))
                    .desired_width(f32::INFINITY),
            );
            cols[1].label("Fiat Price:");
            cols[1].add(
                egui::TextEdit::singleline(&mut f_ui.offer_fiat_amount_str)
                    .margin(egui::Margin::symmetric(8, 7))
                    .desired_width(f32::INFINITY),
            );
        });
        ui.add_space(4.0);
        if ui
            .add_sized(
                [ui.available_width(), 36.0],
                egui::Button::new(
                    RichText::new("Post Fiat Offer")
                        .strong()
                        .color(Color32::WHITE),
                )
                .fill(pal.btn),
            )
            .clicked()
        {
            review::request(
                ui.ctx(),
                Review::new(
                    "You're posting a P2P offer",
                    "Post offer",
                    UserCommand::PostP2pFiatOffer {
                        fiat_rail_code: format!("{FIAT_OFFER_PREFIX}{}", rail.0),
                        fiat_amount_str: f_ui.offer_fiat_amount_str.trim().to_owned(),
                        xcr_amount_str: f_ui.offer_xcr_str.clone(),
                    },
                )
                .hero(format!("{} XCR", f_ui.offer_xcr_str.trim()))
                .line("You sell", format!("{} XCR", f_ui.offer_xcr_str.trim()))
                .line(
                    "You're paid",
                    format!("{} via {}", f_ui.offer_fiat_amount_str.trim(), rail.1),
                )
                .warn("Anyone can respond to this offer. Make sure the price is right before posting."),
            );
        }

        ui.add_space(8.0);
        ui.separator();
        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new("Lock 2-of-3 Seller Escrow + Bond").strong());
            if !my_pk_hex.is_empty() && ui.button("Copy My PubKey").clicked() {
                ui.ctx().copy_text(my_pk_hex.to_owned());
            }
        });
        ui.label("Buyer 66-Hex PublicKey (from matched Buyer):");
        ui.add(
            egui::TextEdit::singleline(&mut f_ui.lock_buyer_pubkey_hex66)
                .margin(egui::Margin::symmetric(8, 7))
                .hint_text("Paste Buyer's 66-hex PublicKey...")
                .desired_width(ui.available_width() - 16.0),
        );
        ui.add_space(4.0);
        ui.columns(2, |cols| {
            cols[0].label("Trade XCR:");
            cols[0].add(
                egui::TextEdit::singleline(&mut f_ui.lock_trade_xcr_str)
                    .margin(egui::Margin::symmetric(8, 7))
                    .desired_width(f32::INFINITY),
            );
            cols[1].label("Payment Ref:");
            cols[1].add(
                egui::TextEdit::singleline(&mut f_ui.lock_fiat_memo)
                    .margin(egui::Margin::symmetric(8, 7))
                    .desired_width(f32::INFINITY),
            );
        });
        ui.add_space(4.0);
        ui.horizontal(|ui| {
            ui.label("Anti-Fraud Bond:");
            ui.add(
                egui::DragValue::new(&mut f_ui.lock_bond_pct)
                    .range(10..=50)
                    .suffix("%"),
            );
        });
        ui.add_space(4.0);
        if ui
            .add_sized(
                [ui.available_width(), 36.0],
                egui::Button::new(
                    RichText::new("Lock 2-of-3 Vault (<250ms)")
                        .strong()
                        .color(Color32::WHITE),
                )
                .fill(pal.btn_green),
            )
            .clicked()
        {
            review::request(
                ui.ctx(),
                Review::new(
                    "You're locking XCR in escrow",
                    "Lock escrow",
                    UserCommand::LockP2pFiatEscrow {
                        buyer_pubkey_hex66: f_ui.lock_buyer_pubkey_hex66.clone(),
                        trade_xcr_str: f_ui.lock_trade_xcr_str.clone(),
                        bond_pct: f_ui.lock_bond_pct,
                        fiat_label: f_ui.lock_fiat_memo.clone(),
                    },
                )
                .hero(format!("{} XCR", f_ui.lock_trade_xcr_str.trim()))
                .address("Buyer's key", f_ui.lock_buyer_pubkey_hex66.trim().to_owned())
                .line("Your bond", format!("{}% of the trade", f_ui.lock_bond_pct))
                .line("For", f_ui.lock_fiat_memo.trim().to_owned())
                .warn("Only release the escrow after the fiat payment has really arrived in your account."),
            );
        }

        ui.add_space(8.0);
        ui.separator();
        ui.label(
            RichText::new("Buyer: Import Seller's `xcrfiat1_` Escrow Ticket")
                .small()
                .strong(),
        );
        ui.horizontal(|ui| {
            let btn_w = 102.0;
            let input_w = (ui.available_width() - btn_w - ui.spacing().item_spacing.x).max(110.0);
            ui.add(
                egui::TextEdit::singleline(&mut f_ui.import_escrow_ticket)
                    .margin(egui::Margin::symmetric(8, 7))
                    .hint_text("Paste xcrfiat1_... ticket")
                    .desired_width(input_w),
            );
            if ui
                .add_sized([btn_w, 26.0], egui::Button::new("Import Ticket"))
                .clicked()
            {
                let _ = cmd_tx.send(UserCommand::ImportP2pFiatTicket {
                    ticket: f_ui.import_escrow_ticket.clone(),
                });
                f_ui.import_escrow_ticket.clear();
            }
        });
    });
}

fn render_p2p_fiat_right_card(
    ui: &mut egui::Ui,
    snap: &UiSnapshot,
    f_ui: &mut P2pFiatUiState,
    pal: &ThemePalette,
) {
    let pf = &snap.p2p_fiat;
    let title = format!(
        "Offers ({}) and trades in progress ({})",
        pf.fiat_offers.len(),
        pf.escrows.len()
    );
    kit::card(ui, &kit::theme(pal), &title, |ui| {
        if pf.fiat_offers.is_empty() {
            ui.label(
                RichText::new(
                    "No open fiat offers yet — post a PayID / Zelle / SEPA offer on the left!",
                )
                .small()
                .color(pal.muted),
            );
        } else {
            for off in pf.fiat_offers.iter().take(4) {
                let rail_clean = off
                    .counter_asset
                    .strip_prefix(FIAT_OFFER_PREFIX)
                    .unwrap_or(&off.counter_asset);
                let rep = pf.reputation_for(&off.maker_address);
                pal.well_frame(10, 8).show(ui, |ui| {
                    ui.label(
                        RichText::new(format!(
                            "{}  for  {} ({rail_clean})",
                            snap.display_amount(off.xcr_amount),
                            if snap.hide_figures {
                                "••••"
                            } else {
                                &off.counter_amount
                            }
                        ))
                        .strong()
                        .color(pal.green),
                    );
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new(format!(
                                "Maker {} · {rep}",
                                off.maker_address.short_hex()
                            ))
                            .small()
                            .color(pal.gold),
                        );
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if ui
                                .button("Use Buyer PubKey")
                                .on_hover_text(
                                    "Pre-fills this peer's verified 66-hex PublicKey into the 2-of-3 Escrow Locker",
                                )
                                .clicked()
                            {
                                f_ui.lock_buyer_pubkey_hex66 =
                                    encode_pubkey_hex66(&off.maker_pubkey);
                                f_ui.lock_trade_xcr_str = off.xcr_amount.to_decimal_string();
                            }
                        });
                    });
                });
                ui.add_space(4.0);
            }
        }

        ui.add_space(8.0);
        ui.separator();
        ui.label(RichText::new("Active 2-of-3 `CredScript` Fiat Escrows:").strong());

        if pf.escrows.is_empty() {
            ui.label(
                RichText::new("No active fiat escrows stored on this device.")
                    .small()
                    .color(pal.muted),
            );
        } else {
            for esc in pf.escrows.iter().rev().take(4) {
                pal.well_frame(10, 8).show(ui, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        ui.label(
                            RichText::new(format!(
                                "Vault {} (Trade {} + {} Bond) · {}",
                                snap.display_amount(esc.total_locked()),
                                snap.display_amount(esc.trade_xcr),
                                snap.display_amount(esc.seller_bond_xcr),
                                if esc.settled {
                                    "Settled"
                                } else {
                                    "Escrowed"
                                }
                            ))
                            .small()
                            .strong(),
                        );
                        if ui.button("Ticket").clicked() {
                            ui.ctx().copy_text(encode_fiat_escrow_ticket(esc));
                        }
                    });

                    if !esc.settled {
                        if esc.buyer_address == snap.pocket_address {
                            ui.add_space(4.0);
                            ui.horizontal_wrapped(|ui| {
                                if ui
                                    .add(
                                        egui::Button::new(
                                            RichText::new("I Sent Fiat — Sign Release")
                                                .small()
                                                .strong()
                                                .color(Color32::WHITE),
                                        )
                                        .fill(pal.btn),
                                    )
                                    .clicked()
                                {
                                    review::request(
                                        ui.ctx(),
                                        Review::new(
                                            "You're confirming you've paid",
                                            "I've sent the payment",
                                            UserCommand::BuyerSignFiatSent {
                                                vault_id: esc.vault_id,
                                            },
                                        )
                                        .hero(esc.fiat_label.clone())
                                        .line("For", esc.trade_xcr.format_display())
                                        .warn("Only confirm once the payment has actually left your account. The seller relies on this."),
                                    );
                                }
                                if !esc.buyer_cosig_hex.is_empty()
                                    && ui.button("Copy Co-Sig").clicked()
                                {
                                    ui.ctx().copy_text(esc.buyer_cosig_hex.clone());
                                }
                            });
                        }

                        if esc.seller_address == snap.pocket_address {
                            ui.add_space(4.0);
                            ui.add(
                                egui::TextEdit::singleline(&mut f_ui.paste_buyer_cosig).margin(egui::Margin::symmetric(8, 7))
                                    .hint_text("Paste Buyer 130-hex Co-Sig (optional if synced)...")
                                    .desired_width(ui.available_width() - 16.0),
                            );
                            ui.add_space(4.0);
                            if ui
                                .add_sized(
                                    [ui.available_width(), 32.0],
                                    egui::Button::new(
                                        RichText::new("Release XCR & Reclaim Bond")
                                            .small()
                                            .strong()
                                            .color(Color32::WHITE),
                                    )
                                    .fill(pal.btn_green),
                                )
                                .clicked()
                            {
                                let sig_in = if !f_ui.paste_buyer_cosig.trim().is_empty() {
                                    f_ui.paste_buyer_cosig.clone()
                                } else {
                                    esc.buyer_cosig_hex.clone()
                                };
                                review::request(
                                    ui.ctx(),
                                    Review::new(
                                        "You're releasing escrow to the buyer",
                                        format!("Release {}", esc.trade_xcr.format_display()),
                                        UserCommand::SellerReleaseFiatEscrow {
                                            vault_id: esc.vault_id,
                                            buyer_cosig_hex: sig_in,
                                        },
                                    )
                                    .hero(esc.trade_xcr.format_display())
                                    .address("Buyer", Hash32(esc.buyer_address.0).to_hex())
                                    .line("Payment expected", esc.fiat_label.clone())
                                    .warn("Check your bank or payment app first: the money must have arrived. Releasing can't be undone."),
                                );
                            }
                        }
                    }
                });
                ui.add_space(4.0);
            }
        }
    });
}

/// How a cash trade goes, step by step, with where the user's open trade stands (§6 Steps).
fn cash_steps(ui: &mut egui::Ui, cx: &Cx) {
    use xcr_cli::swaps::FiatStep;
    use xcr_ui::Step;
    const STEPS: [Step<'static>; 4] = [
        Step {
            title: "Agree a trade",
            detail: "Take an offer, or post one for someone else to take.",
            actor: "You",
        },
        Step {
            title: "The XCR goes into a lock",
            detail: "The seller's XCR and a bond wait in a shared lock nobody can take alone.",
            actor: "The seller",
        },
        Step {
            title: "Send the bank transfer",
            detail: "The buyer pays the seller's account, then confirms in Credits.",
            actor: "The buyer",
        },
        Step {
            title: "The seller releases the XCR",
            detail: "Once the money has arrived, the seller releases the XCR to the buyer.",
            actor: "The seller",
        },
    ];
    let me = cx.snap.pocket_address;
    let current = cx
        .snap
        .p2p_fiat
        .escrows
        .iter()
        .filter(|e| !e.settled && (e.buyer_address == me || e.seller_address == me))
        .map(|e| match e.step_for(&me) {
            FiatStep::BuyerPays | FiatStep::SellerWaits => 2,
            FiatStep::BuyerWaits | FiatStep::SellerReleases => 3,
            FiatStep::Done => 4,
        })
        .min()
        .unwrap_or(0);
    let th = cx.th;
    let title = if current == 0 {
        "How a cash trade works"
    } else {
        "Your cash trade"
    };
    kit::card(ui, &th, title, |ui| {
        xcr_ui::Stepper::new(&STEPS, current).show(ui, &th);
    });
}
