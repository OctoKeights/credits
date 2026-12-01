//! Advanced: the private balance, auditor access, and the details behind the wallet (its full
//! id, the pinned release key, where data lives).

use eframe::egui;
use xcr_ui::{AmountInput, Button, Icon, space};

use crate::backend::UserCommand;
use crate::kit;
use crate::nav::Screen;
use crate::review::{self, Review};
use crate::shell::Cx;
use crate::updater::OFFICIAL_RELEASE_PUBKEY_HEX;

#[derive(Default)]
pub struct AdvancedUi {
    shield_amount: String,
}

pub fn show(ui: &mut egui::Ui, cx: &mut Cx, st: &mut AdvancedUi) {
    let th = cx.th;
    kit::page_header(ui, &th, "Advanced", Screen::Advanced.blurb(), |_| {});
    kit::split(
        ui,
        &mut (&mut *cx, &mut *st),
        |ui, (cx, st)| private_balance(ui, cx, st),
        |ui, (cx, st)| details(ui, cx),
    );
}

fn private_balance(ui: &mut egui::Ui, cx: &mut Cx, st: &mut AdvancedUi) {
    let th = cx.th;
    let snap = cx.snap;
    kit::card(ui, &th, "Private balance", |ui| {
        kit::para(
            ui,
            &th,
            "XCR in your private balance hides who sent it, who received it and how much. No trusted setup.",
        );
        ui.add_space(space::SM);
        let (n, unit) = super::number_and_unit(snap, snap.shielded_balance);
        xcr_ui::StatTile::new("Private balance", &n)
            .unit(unit)
            .icon(Icon::Hide, xcr_ui::Tone::Info)
            .show(ui, &th);
        ui.add_space(space::SM);
        kit::form(ui, |ui| {
            let amount =
                xcr_sdk::parse_decimal_xcr(st.shield_amount.trim()).filter(|a| !a.is_zero());
            AmountInput::new(
                "Move into the private balance",
                &mut st.shield_amount,
                "XCR",
            )
            .available(&format!(
                "Available: {}",
                snap.display_amount(snap.available_wallet_balance())
            ))
            .show(ui, &th);
            ui.add_space(space::SM);
            let blocked = match amount {
                None => Some("Enter an amount"),
                Some(a) if a > snap.available_wallet_balance() => Some("Not enough XCR available"),
                _ => None,
            };
            kit::button_row(ui, |ui| {
                if Button::primary("Make private")
                    .icon(Icon::Hide)
                    .blocked(blocked)
                    .show(ui, &th)
                    .clicked()
                    && let Some(a) = amount
                {
                    review::request(
                        ui.ctx(),
                        Review::new(
                            "You're moving XCR into your private balance",
                            format!("Make {} private", a.format_display()),
                            UserCommand::ShieldDeposit {
                                amount_str: a.to_decimal_string(),
                            },
                        )
                        .summary(format!(
                            "You move {} into your private balance.",
                            a.format_display()
                        ))
                        .hero(a.format_display())
                        .line("From", "Your available balance")
                        .line("To", "Your private balance"),
                    );
                }
                if kit::secondary(ui, &th, Icon::Refresh, "Look for private payments")
                    .on_hover_text("Scans the network for private payments to you")
                    .clicked()
                {
                    cx.send(UserCommand::RefreshShieldedScan);
                }
            });
        });
        kit::divider(ui, &th);
        kit::subheading(ui, &th, "Auditor access");
        kit::para(
            ui,
            &th,
            "A view key lets someone you choose, like an accountant, see your private payments. It can't spend anything.",
        );
        if !snap.viewing_key_uri.is_empty() {
            kit::copy_field(ui, &th, "View key", &snap.viewing_key_uri, true);
        }
    });
}

fn details(ui: &mut egui::Ui, cx: &mut Cx) {
    let th = cx.th;
    let snap = cx.snap;
    kit::card(ui, &th, "Wallet details", |ui| {
        if !snap.full_address_hex.is_empty() {
            kit::copy_field(ui, &th, "Full wallet id", &snap.full_address_hex, true);
            ui.add_space(space::XS);
        }
        kit::copy_field(
            ui,
            &th,
            "Pinned release key",
            OFFICIAL_RELEASE_PUBKEY_HEX,
            true,
        );
        ui.add_space(space::XS);
        kit::copy_field(
            ui,
            &th,
            "Data folder",
            &cx.host.app_dir.display().to_string(),
            true,
        );
        ui.add_space(space::XS);
        kit::note(
            ui,
            &th,
            "Updates are installed only when they're signed with the pinned release key.",
        );
    });
}
