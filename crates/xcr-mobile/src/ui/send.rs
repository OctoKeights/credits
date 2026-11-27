//! Send XCR or a native token, with live recipient validation and a review step.

use egui::{RichText, Ui};
use xcr_sdk::parse_decimal_xcr;
use xcr_types::{Amount, Hash32, MIN_BASE_FEE_BITS};

use super::theme::Palette;
use super::{Review, widgets};
use crate::core::{Command, Recipient, Snapshot, format_units, parse_recipient};

#[derive(Default)]
pub struct State {
    /// `None` sends XCR, otherwise a native asset.
    asset: Option<Hash32>,
    to: String,
    amount: String,
    memo: String,
    fee_in_asset: bool,
    /// The last recipient text we pre-filled amount / memo from, so we don't overwrite edits.
    filled_from: String,
}

pub fn show(ui: &mut Ui, pal: &Palette, snap: &Snapshot, st: &mut State) -> Option<Review> {
    let mut review = None;
    let owned: Vec<_> = snap
        .market
        .assets
        .iter()
        .filter(|a| a.owner_balance > 0)
        .collect();
    if st
        .asset
        .is_some_and(|id| !owned.iter().any(|a| a.asset_id == id))
    {
        st.asset = None;
    }

    pal.card_frame().show(ui, |ui| {
        ui.set_width(ui.available_width());
        widgets::section_title(ui, pal, "Send");

        if !owned.is_empty() {
            let current = st
                .asset
                .and_then(|id| snap.market.asset(&id))
                .map_or("XCR", |a| a.ticker.as_str())
                .to_owned();
            ui.label(RichText::new("Currency").size(14.0).color(pal.muted));
            egui::ComboBox::from_id_salt("send_asset")
                .width(ui.available_width())
                .selected_text(RichText::new(current).size(17.0))
                .show_ui(ui, |ui| {
                    ui.selectable_value(&mut st.asset, None, "XCR");
                    for a in &owned {
                        ui.selectable_value(&mut st.asset, Some(a.asset_id), &a.ticker);
                    }
                });
        }

        widgets::field(
            ui,
            pal,
            "To",
            &mut st.to,
            "xcr1_…, @handle or xcrstealth1_…",
        );
        let parsed = (!st.to.trim().is_empty()).then(|| parse_recipient(&st.to));
        match &parsed {
            Some(Ok(p)) => {
                let (label, col) = if p.recipient.is_private() {
                    (
                        "Private payment: amount and recipient stay hidden",
                        pal.green,
                    )
                } else {
                    ("Public address", pal.muted)
                };
                ui.label(RichText::new(format!("✔ {label}")).size(13.5).color(col));
                // A scanned or pasted payment request can carry an amount and memo.
                if st.filled_from != st.to {
                    st.filled_from = st.to.clone();
                    if let Some(a) = p.amount {
                        st.amount = plain_xcr(a);
                    }
                    if let Some(m) = &p.memo {
                        st.memo = m.clone();
                    }
                }
            }
            Some(Err(e)) => widgets::error(ui, pal, &e.to_string()),
            None => {}
        }

        match st.asset.and_then(|id| snap.market.asset(&id)) {
            None => review = send_xcr(ui, pal, snap, st, parsed),
            Some(asset) => {
                let asset = asset.clone();
                review = send_asset(ui, pal, snap, st, parsed, &asset);
            }
        }
    });
    review
}

fn send_xcr(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    st: &mut State,
    parsed: Option<Result<crate::core::ParsedRecipient, crate::core::RecipientError>>,
) -> Option<Review> {
    let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
    widgets::amount(ui, pal, "Amount", &mut st.amount, "XCR");
    ui.horizontal(|ui| {
        widgets::note(
            ui,
            pal,
            &format!("Available {}", snap.show(snap.available())),
        );
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if ui.small_button("Max").clicked() {
                st.amount = plain_xcr(snap.available().checked_sub(fee).unwrap_or(Amount::ZERO));
            }
        });
    });

    let private = matches!(&parsed, Some(Ok(p)) if p.recipient.is_private());
    if private {
        widgets::field(
            ui,
            pal,
            "Note (optional, end-to-end encrypted)",
            &mut st.memo,
            "Dinner",
        );
        if st.memo.len() > 64 {
            widgets::error(ui, pal, "Notes are limited to 64 bytes.");
        }
    }

    let amount = parse_decimal_xcr(st.amount.trim()).filter(|a| !a.is_zero());
    let too_much = amount.is_some_and(|a| a.saturating_add(fee) > snap.available());
    if too_much {
        widgets::error(ui, pal, "That's more than you have available.");
    } else if !st.amount.trim().is_empty() && amount.is_none() {
        widgets::error(ui, pal, "Enter an amount like 5 or 2.50.");
    }

    let recipient = parsed.and_then(Result::ok).map(|p| p.recipient);
    let can = recipient.is_some()
        && amount.is_some()
        && !too_much
        && st.memo.len() <= 64
        && snap.busy.is_none();
    ui.add_space(4.0);
    if !widgets::primary(ui, pal, "Review", can).clicked() {
        return None;
    }
    let (to, amount) = (recipient?, amount?);
    let kind = if to.is_private() {
        "Private (stealth)"
    } else {
        "Public, fee-free daily transfer"
    };
    let memo = if private {
        st.memo.trim().to_owned()
    } else {
        String::new()
    };
    let mut r = Review::new(
        format!("Send {}", snap.show(amount)),
        "Confirm and send",
        Command::Send {
            to: to.clone(),
            amount,
            memo: memo.clone(),
        },
    )
    .line("To", to.as_str())
    .line("Type", kind)
    .line("Network fee", snap.show(fee))
    .line("Network", snap.network.label());
    if !memo.is_empty() {
        r = r.line("Note", memo);
    }
    if matches!(to, Recipient::Pocket(_)) {
        r = r.warn("Public payments are visible on chain. Ask for an @handle or private address if you'd rather not be seen.");
    }
    st.amount.clear();
    st.memo.clear();
    Some(r.warn("Payments can't be reversed. Check the recipient carefully."))
}

fn send_asset(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    st: &mut State,
    parsed: Option<Result<crate::core::ParsedRecipient, crate::core::RecipientError>>,
    asset: &crate::core::MarketAsset,
) -> Option<Review> {
    widgets::amount(ui, pal, "Units", &mut st.amount, &asset.ticker);
    widgets::note(
        ui,
        pal,
        &format!(
            "You have {}",
            format_units(asset.owner_balance, &asset.ticker, snap.hide_figures)
        ),
    );
    ui.checkbox(
        &mut st.fee_in_asset,
        format!("Pay the network fee in {}", asset.ticker),
    );

    let units = st.amount.trim().parse::<u64>().ok().filter(|u| *u > 0);
    if !st.amount.trim().is_empty() && units.is_none() {
        widgets::error(ui, pal, "Enter whole units.");
    }
    let too_much = units.is_some_and(|u| u > asset.owner_balance);
    if too_much {
        widgets::error(ui, pal, "That's more than you hold.");
    }
    let recipient = match parsed {
        Some(Ok(p)) if matches!(p.recipient, Recipient::Stealth(_) | Recipient::Remote(_)) => {
            widgets::error(
                ui,
                pal,
                "Tokens go to a public xcr1_ address or @handle, not a private address.",
            );
            None
        }
        Some(Ok(p)) => Some(p.recipient),
        _ => None,
    };
    let can = recipient.is_some() && units.is_some() && !too_much && snap.busy.is_none();
    ui.add_space(4.0);
    if !widgets::primary(ui, pal, "Review", can).clicked() {
        return None;
    }
    let (to, units) = (recipient?, units?);
    st.amount.clear();
    Some(
        Review::new(
            format!("Send {units} {}", asset.ticker),
            "Confirm and send",
            Command::SendAsset {
                asset_id: asset.asset_id,
                ticker: asset.ticker.clone(),
                to: to.as_str().to_owned(),
                units,
                fee_in_asset: st.fee_in_asset,
            },
        )
        .line("To", to.as_str())
        .line(
            "Fee paid in",
            if st.fee_in_asset {
                asset.ticker.as_str()
            } else {
                "XCR"
            },
        )
        .line("Network", snap.network.label())
        .warn("Transfers can't be reversed. Check the recipient carefully."),
    )
}

/// `Amount` as a plain decimal for an input box (`12.5`, not `12.500000 XCR`).
fn plain_xcr(a: Amount) -> String {
    let whole = a.bits() / xcr_types::BITS_PER_CREDIT;
    let frac = a.bits() % xcr_types::BITS_PER_CREDIT;
    if frac == 0 {
        whole.to_string()
    } else {
        format!("{whole}.{frac:06}")
            .trim_end_matches('0')
            .to_owned()
    }
}
