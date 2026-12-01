//! Grow (`docs/DESIGN.md` §7): the 24-hour Safety Vault, pool liquidity, and on desktop what
//! this computer has earned.

use eframe::egui;
use xcr_types::Amount;
use xcr_ui::{AmountInput, Button, EmptyState, Icon, StatusChip, TextRole, Tone, space};

use crate::backend::{UserCommand, format_vault_remaining, vault_unlock_progress};
use crate::exchange::{self, ExchangeUiState};
use crate::kit;
use crate::nav::{GROW_SEGMENTS, Screen, Target};
use crate::review::{self, Review};
use crate::shell::Cx;

#[derive(Default)]
pub struct GrowUi {
    pub segment: usize,
    amount: String,
}

pub fn show(
    ui: &mut egui::Ui,
    cx: &mut Cx,
    st: &mut GrowUi,
    ex: &mut ExchangeUiState,
    family: &mut crate::family_tab::FamilyUi,
) {
    let th = cx.th;
    kit::page_header(ui, &th, "Grow", Screen::Grow.blurb(), |_| {});
    kit::segments(ui, &th, &mut st.segment, &GROW_SEGMENTS);
    ui.add_space(space::MD);
    if st.segment == 0 {
        kit::split_ratio(
            ui,
            0.55,
            &mut (&mut *cx, &mut *st),
            |ui, (cx, st)| vault_card(ui, cx, st),
            |ui, (cx, _)| {
                withdrawals_card(ui, cx);
                earned_card(ui, cx);
            },
        );
        // Guardian approval for vault withdrawals (family and recovery).
        crate::family_tab::render_guardian(ui, cx.snap, family, cx.host.cmd_tx, &cx.th.pal);
    } else {
        exchange::pools_segment(ui, cx, ex);
    }
}

fn vault_card(ui: &mut egui::Ui, cx: &mut Cx, st: &mut GrowUi) {
    let th = cx.th;
    let snap = cx.snap;
    kit::card(ui, &th, "Safety Vault", |ui| {
        kit::para(
            ui,
            &th,
            "Money in the vault takes 24 hours to come out. If someone tricks you or gets into this computer, cancel the withdrawal and keep everything.",
        );
        ui.add_space(space::SM);
        kit::columns(ui, 2, |c| {
            for (col, label, value, tone, icon) in [
                (
                    0,
                    "In the vault",
                    snap.vault.balance,
                    Tone::Warning,
                    Icon::Vault,
                ),
                (
                    1,
                    "Available",
                    snap.available_wallet_balance(),
                    Tone::Success,
                    Icon::Coins,
                ),
            ] {
                let (n, unit) = super::number_and_unit(snap, value);
                xcr_ui::StatTile::new(label, &n)
                    .unit(unit)
                    .icon(icon, tone)
                    .show(&mut c[col], &th);
            }
        });
        ui.add_space(space::MD);
        kit::form(ui, |ui| {
            let amount = xcr_sdk::parse_decimal_xcr(st.amount.trim()).filter(|a| !a.is_zero());
            AmountInput::new("Amount", &mut st.amount, "XCR")
                .available(&format!(
                    "Available {} \u{00b7} in the vault {}",
                    snap.display_amount(snap.available_wallet_balance()),
                    snap.display_amount(snap.vault.balance)
                ))
                .show(ui, &th);
            ui.add_space(space::SM);
            let fee = Amount::from_bits(xcr_types::MIN_BASE_FEE_BITS);
            let into_blocked = match amount {
                None => Some("Enter an amount"),
                Some(a) if a.saturating_add(fee) > snap.available_wallet_balance() => {
                    Some("Not enough XCR available")
                }
                _ => None,
            };
            // With no amount the main button says so; this one keeps its name.
            let out_blocked = match amount {
                None => Some("Start a withdrawal"),
                Some(a) if a > snap.vault.balance => Some("Not that much in the vault"),
                _ => None,
            };
            kit::button_row(ui, |ui| {
                if Button::primary("Move into vault")
                    .icon(Icon::Vault)
                    .blocked(into_blocked)
                    .show(ui, &th)
                    .clicked()
                    && let Some(a) = amount
                {
                    review::request(
                        ui.ctx(),
                        Review::new(
                            "You're moving XCR into the Safety Vault",
                            format!("Move {}", a.format_display()),
                            UserCommand::VaultDeposit {
                                amount_str: a.to_decimal_string(),
                            },
                        )
                        .summary(format!(
                            "You move {} into your Safety Vault.",
                            a.format_display()
                        ))
                        .detail("Taking it out again takes 24 hours, and you can cancel that.")
                        .hero(a.format_display())
                        .line("From", "Your available balance")
                        .line("Network fee (at most)", fee.format_display()),
                    );
                }
                if Button::secondary("Start a withdrawal")
                    .icon(Icon::Pending)
                    .blocked(out_blocked)
                    .show(ui, &th)
                    .clicked()
                    && let Some(a) = amount
                {
                    review::request(
                        ui.ctx(),
                        Review::new(
                            "You're taking XCR out of the Safety Vault",
                            format!("Withdraw {}", a.format_display()),
                            UserCommand::VaultQueueWithdraw {
                                amount_str: a.to_decimal_string(),
                            },
                        )
                        .summary(format!(
                            "You start taking {} out of your Safety Vault.",
                            a.format_display()
                        ))
                        .detail("It reaches your available balance in 24 hours. Until then you can cancel it.")
                        .hero(a.format_display())
                        .line("Arrives", "In 24 hours"),
                    );
                }
            });
        });
    });
}

fn withdrawals_card(ui: &mut egui::Ui, cx: &mut Cx) {
    let th = cx.th;
    let snap = cx.snap;
    kit::card(ui, &th, "Withdrawals on their way", |ui| {
        if snap.vault.pending.is_empty() {
            EmptyState::new(
                Icon::Vault,
                "Nothing on its way",
                "When you take money out of the vault, it waits here for 24 hours.",
            )
            .show(ui, &th);
            return;
        }
        for w in &snap.vault.pending {
            ui.horizontal(|ui| {
                ui.label(kit::figure(snap.display_amount(w.amount), th.pal.text));
                StatusChip::new(
                    Tone::Warning,
                    Icon::Timer,
                    format_vault_remaining(w.unlock_at_ms),
                )
                .show(ui, &th);
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if Button::destructive("Cancel withdrawal")
                        .compact()
                        .show(ui, &th)
                        .clicked()
                    {
                        review::request(
                            ui.ctx(),
                            Review::new(
                                "You're cancelling a vault withdrawal",
                                "Cancel withdrawal",
                                UserCommand::VaultEmergencyUndo { id: w.id },
                            )
                            .summary(format!(
                                "You cancel taking {} out of the vault.",
                                snap.display_amount(w.amount)
                            ))
                            .detail("It stays safe in your Safety Vault.")
                            .line("Withdrawal", format!("#{}", w.id)),
                        );
                    }
                });
            });
            kit::progress(
                ui,
                &th,
                vault_unlock_progress(w.unlock_at_ms),
                "Cancel it if you didn't start it.",
                Tone::Warning,
            );
            kit::divider(ui, &th);
        }
    });
}

fn earned_card(ui: &mut egui::Ui, cx: &mut Cx) {
    let th = cx.th;
    let snap = cx.snap;
    let (_, open) = kit::card_with_action(ui, &th, "Earned by this computer", "Mining", |ui| {
        ui.label(kit::figure(
            format!("+{}", snap.display_amount(snap.session_earned)),
            th.pal.success,
        ));
        ui.label(
            TextRole::Subhead
                .text(if snap.earning_enabled {
                    "Since Credits opened. It keeps earning every 60 seconds."
                } else {
                    "Since Credits opened. Earning is paused."
                })
                .color(th.pal.text_muted),
        );
    });
    if open {
        cx.go = Some(Target::screen(Screen::Mining));
    }
}
