//! Ownership (`docs/DESIGN.md` §7): deeds and endorsements, the deposit filter (who may pay
//! you), and proving to an exchange that this wallet is yours.

use eframe::egui;
use xcr_ui::{Icon, TextField, Tone, space};

use crate::kit;
use crate::nav::Screen;
use crate::ownership_ui::{self, OwnershipUi};
use crate::shell::Cx;

#[derive(Default)]
pub struct OwnershipScreenUi {
    pub inner: OwnershipUi,
    challenge: String,
    proof: Option<Result<String, String>>,
}

pub fn show(ui: &mut egui::Ui, cx: &mut Cx, st: &mut OwnershipScreenUi) {
    let th = cx.th;
    kit::page_header(ui, &th, "Ownership", Screen::Ownership.blurb(), |_| {});
    ownership_ui::render_deeds_and_endorsements(ui, cx, &mut st.inner);
    kit::split(
        ui,
        &mut (&mut *cx, &mut *st),
        |ui, (cx, st)| ownership_ui::render_deposit_filter_card(ui, cx, &mut st.inner),
        |ui, (cx, st)| proof_card(ui, cx, st),
    );
}

/// "Prove this wallet is yours": signs an exchange's challenge so it can check a self-hosted
/// wallet before sending to it (`docs/FINANCIAL_REGULATION.md` 2.2).
fn proof_card(ui: &mut egui::Ui, cx: &mut Cx, st: &mut OwnershipScreenUi) {
    let th = cx.th;
    kit::card(ui, &th, "Prove this wallet is yours", |ui| {
        kit::para(
            ui,
            &th,
            "An exchange may ask you to prove this wallet is yours before it sends you money. Paste the challenge it gives you. The proof shows you control your address and nothing else: no balance, no history.",
        );
        ui.add_space(space::SM);
        let edit = TextField::new("Challenge from the exchange", &mut st.challenge)
            .hint("For example: ExampleX withdrawal 4f1c")
            .show(ui, &th);
        if edit.changed() {
            st.proof = None;
        }
        ui.add_space(space::SM);
        let submit = edit.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
        let blocked = st
            .challenge
            .trim()
            .is_empty()
            .then_some("Paste the challenge");
        let create = xcr_ui::Button::secondary("Create proof")
            .icon(Icon::Ownership)
            .blocked(blocked)
            .show(ui, &th)
            .clicked();
        if (create || submit) && blocked.is_none() {
            st.proof = Some(
                cx.host
                    .secrets
                    .prove_ownership(&st.challenge)
                    .unwrap_or_else(|| Err(String::from("Unlock your wallet first."))),
            );
        }
        match &st.proof {
            Some(Ok(proof)) => {
                ui.add_space(space::XS);
                kit::status_line(
                    ui,
                    &th,
                    Tone::Success,
                    Icon::Check,
                    "Proof ready. Copy it and paste it where the exchange asks.",
                );
                kit::copy_field(ui, &th, "Proof", proof, true);
            }
            Some(Err(msg)) => {
                ui.add_space(space::XS);
                kit::status_line(ui, &th, Tone::Danger, Icon::Failed, msg);
            }
            None => {}
        }
    });
}
