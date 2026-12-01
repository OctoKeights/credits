//! Send XCR or a token: the recipient (typed, pasted or scanned, checked as you go), the amount,
//! then the review sheet with the full address in groups before anything is signed.

use egui::Ui;
use xcr_sdk::parse_decimal_xcr;
use xcr_types::{Amount, Hash32, MIN_BASE_FEE_BITS};
use xcr_ui::{Card, Icon, ListRow, StatusChip, TextField, Tone};

use super::Review;
use super::theme::Palette;
use super::widgets;
use crate::core::{
    Command, MarketAsset, ParsedRecipient, Recipient, RecipientError, Snapshot, format_units,
    parse_recipient, plain_xcr,
};

#[derive(Default)]
pub struct State {
    /// `None` sends XCR, otherwise a native token.
    asset: Option<Hash32>,
    pub(super) to: String,
    pub(super) amount: String,
    pub(super) memo: String,
    fee_in_asset: bool,
    /// The recipient text we last pre-filled amount / note from, so edits aren't overwritten.
    filled_from: String,
    /// The Paste button was tapped; the shell delivers the clipboard next frame.
    pub(super) paste_requested: bool,
    /// This phone has a camera the app can scan with.
    pub(super) can_scan: bool,
    /// The Scan button was tapped; the shell opens the scanner.
    pub(super) scan_requested: bool,
    /// "They receive" for a converting payment (`super::convert`).
    convert: super::convert::State,
}

type Parsed = Option<Result<ParsedRecipient, RecipientError>>;

pub fn show(ui: &mut Ui, pal: &Palette, snap: &Snapshot, st: &mut State) -> Option<Review> {
    let theme = widgets::th(ui, pal);
    let owned: Vec<&MarketAsset> = snap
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

    let mut review = None;
    let _ = Card::new().show(ui, &theme, |ui| {
        ui.spacing_mut().item_spacing.y = xcr_ui::space::SM;
        if !owned.is_empty() {
            widgets::label(ui, pal, "What you send");
            ui.horizontal_wrapped(|ui| {
                if widgets::chip(ui, pal, "XCR", st.asset.is_none()).clicked() {
                    st.asset = None;
                }
                for a in &owned {
                    if widgets::chip(ui, pal, &a.ticker, st.asset == Some(a.asset_id)).clicked() {
                        st.asset = Some(a.asset_id);
                    }
                }
            });
        }

        // Recipient: checked as you type, never placeholder-only.
        let parsed: Parsed = (!st.to.trim().is_empty()).then(|| parse_recipient(&st.to));
        let err = match &parsed {
            Some(Err(e)) => Some(e.to_string()),
            _ => None,
        };
        let _ = TextField::new("To", &mut st.to)
            .hint("@handle, address or payment request")
            .helper("Paste, scan, or type an @handle.")
            .error(err.as_deref())
            .mono()
            .show(ui, &theme);
        ui.horizontal(|ui| {
            if widgets::pill_icon(ui, pal, Icon::Copy, "Paste").clicked() {
                st.paste_requested = true;
            }
            if st.can_scan && widgets::pill_icon(ui, pal, Icon::Scan, "Scan QR code").clicked() {
                st.scan_requested = true;
            }
        });
        if let Some(Ok(p)) = &parsed {
            recipient_row(ui, pal, &p.recipient);
            if st.filled_from != st.to {
                st.filled_from = st.to.clone();
                if let Some(a) = p.amount {
                    st.amount = plain_xcr(a.bits());
                }
                if let Some(m) = &p.memo {
                    st.memo = m.clone();
                }
            }
        }

        review = match st.asset.and_then(|id| snap.market.asset(&id)).cloned() {
            None => send_xcr(ui, pal, snap, st, parsed),
            Some(asset) => send_asset(ui, pal, snap, st, parsed, &asset),
        };
    });

    widgets::note(
        ui,
        pal,
        "Private payments hide the amount and who you paid. Public addresses get 3 fee-free transfers a day.",
    );
    review
}

/// Who the recipient is, once the input is recognised.
fn recipient_row(ui: &mut Ui, pal: &Palette, r: &Recipient) {
    let (icon, kind) = match r {
        Recipient::Stealth(_) => (Icon::Security, "Private address"),
        Recipient::StealthId(_) => (Icon::Security, "Private address (short code)"),
        Recipient::Handle(_) => (Icon::Contacts, "Handle: paid privately when possible"),
        Recipient::Remote(_) => (Icon::Network, "Domain handle: paid privately"),
        Recipient::Pocket(_) => (Icon::Show, "Public address"),
    };
    let s = r.as_str();
    let shown = if s.chars().count() > 26 {
        let head: String = s.chars().take(14).collect();
        let tail: String = s
            .chars()
            .rev()
            .take(6)
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect();
        format!("{head}…{tail}")
    } else {
        s.to_owned()
    };
    pal.well().show(ui, |ui| {
        ui.set_width(ui.available_width());
        let _ = ListRow::new(&shown)
            .avatar(xcr_ui::Avatar::Icon(icon, Tone::Info))
            .subtitle(kind)
            .chip(StatusChip::new(Tone::Success, Icon::Check, "Recognised"))
            .static_row()
            .show(ui, &widgets::th(ui, pal));
    });
}

/// No payment to this recipient in the activity this phone remembers.
fn first_time(snap: &Snapshot, to: &str) -> bool {
    !snap
        .activity
        .iter()
        .any(|a| a.ok && a.text.starts_with("Sent") && a.text.contains(to))
}

fn send_xcr(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    st: &mut State,
    parsed: Parsed,
) -> Option<Review> {
    let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
    let amount = parse_decimal_xcr(st.amount.trim()).filter(|a| !a.is_zero());
    let too_much = amount.is_some_and(|a| a.saturating_add(fee) > snap.available());
    let bad_number = !st.amount.trim().is_empty() && amount.is_none();
    let error = if too_much {
        Some(format!(
            "That's more than the {} you can send",
            snap.show(snap.available())
        ))
    } else if bad_number {
        Some(String::from("Enter an amount like 5 or 2.50"))
    } else {
        None
    };
    let available = format!("Available: {}", snap.show(snap.available()));
    let (_, max) = widgets::amount_full(
        ui,
        pal,
        "Amount",
        &mut st.amount,
        "XCR",
        &available,
        error.as_deref(),
        true,
    );
    if max {
        st.amount = plain_xcr(
            snap.available()
                .checked_sub(fee)
                .unwrap_or(Amount::ZERO)
                .bits(),
        );
    }

    let private = matches!(&parsed, Some(Ok(p)) if p.recipient.is_private());
    if private {
        let long = (st.memo.len() > 64).then_some("Notes can be up to 64 characters.");
        let _ = TextField::new("Note (optional, only they can read it)", &mut st.memo)
            .hint("Dinner on Friday")
            .error(long)
            .show(ui, &widgets::th(ui, pal));
    }

    let recipient = parsed
        .as_ref()
        .and_then(|p| p.as_ref().ok())
        .map(|p| p.recipient.clone());

    // The button says what's missing instead of just greying out.
    let (label, can) = if st.to.trim().is_empty() {
        ("Enter a recipient", false)
    } else if recipient.is_none() {
        ("Check the address", false)
    } else if st.amount.trim().is_empty() {
        ("Enter an amount", false)
    } else if amount.is_none() {
        ("Enter an amount like 5 or 2.50", false)
    } else if too_much {
        ("Not enough XCR", false)
    } else if st.memo.len() > 64 {
        ("Shorten the note", false)
    } else if snap.busy.is_some() {
        ("Please wait…", false)
    } else {
        ("Review", true)
    };
    if !widgets::primary(ui, pal, label, can).clicked() {
        return None;
    }
    let (to, amount) = (recipient?, amount?);
    let memo = if private {
        st.memo.trim().to_owned()
    } else {
        String::new()
    };
    st.amount.clear();
    st.memo.clear();
    Some(xcr_review(snap, &to, amount, memo))
}

fn xcr_review(snap: &Snapshot, to: &Recipient, amount: Amount, memo: String) -> Review {
    let fee = Amount::from_bits(MIN_BASE_FEE_BITS);
    let kind = match to {
        Recipient::Pocket(_) => "Public, may be fee-free",
        Recipient::Handle(_) => "Fee-free or private",
        _ => "Private",
    };
    let name = match to {
        Recipient::Handle(h) | Recipient::Remote(h) => Some(h.clone()),
        _ => None,
    };
    let who = name.clone().unwrap_or_else(|| String::from("this address"));
    let shown = snap.show(amount);
    let mut r = Review::new(
        "You're sending",
        format!("Send {shown}"),
        Command::Send {
            to: to.clone(),
            amount,
            memo: memo.clone(),
        },
    )
    .hero(shown.clone())
    .summary(format!("You send {shown} to {who}."))
    .detail(format!(
        "They receive {shown}. The network fee is separate."
    ))
    .line("Amount", shown)
    .line("Network fee (at most)", snap.show(fee))
    .line("Type", kind)
    .line("Network", snap.network.label())
    .total("Total (at most)", snap.show(amount.saturating_add(fee)))
    .first_time(first_time(snap, to.as_str()));
    if let Some(n) = name {
        r = r.recipient(n);
    }
    // A handle is looked up when the payment is signed: show it by name, not as an address.
    r = match to {
        Recipient::Handle(h) | Recipient::Remote(h) => r.line("To", h.clone()),
        _ => r.address("To", to.as_str()),
    };
    if !memo.is_empty() {
        r = r.line("Note", memo);
    }
    if matches!(to, Recipient::Pocket(_)) {
        r = r.warn("Public payments are visible to anyone. Ask for an @handle to pay privately.");
    }
    // The cancel window where it applies, then the contact and look-alike checks.
    let r = r.cancel_window(super::cancellable::offer(snap, to, amount));
    let mut r = super::safety::annotate(r, snap, to.as_str(), amount);
    // The safeguards say "first payment" themselves when the notebook knows it is; one note
    // is enough.
    if r.warnings.iter().any(|w| w.starts_with("First payment")) {
        r.first_time = false;
    }
    r
}

/// A representative review, for screenshots of the sheet.
pub(super) fn sample_review(snap: &Snapshot) -> Review {
    xcr_review(
        snap,
        &Recipient::Stealth(snap.stealth_uri.clone()),
        Amount::from_bits(25_000_000),
        String::from("Dinner on Friday"),
    )
}

/// A first, large payment to a new @handle: the review starts with its cancel window on.
pub(super) fn sample_cancellable_review(snap: &Snapshot) -> Review {
    xcr_review(
        snap,
        &Recipient::Handle(String::from("@maya.xcr")),
        Amount::from_bits(250_000_000),
        String::new(),
    )
}

fn send_asset(
    ui: &mut Ui,
    pal: &Palette,
    snap: &Snapshot,
    st: &mut State,
    parsed: Parsed,
    asset: &MarketAsset,
) -> Option<Review> {
    // Converting payment: they receive XCR or another token instead.
    if super::convert::payout_chips(ui, pal, snap, &mut st.convert, asset) {
        let to = match &parsed {
            Some(Ok(p)) if matches!(p.recipient, Recipient::Pocket(_) | Recipient::Handle(_)) => {
                Some(&p.recipient)
            }
            _ => None,
        };
        let typed = !st.to.trim().is_empty();
        return super::convert::show(ui, pal, snap, &mut st.convert, asset, typed, to);
    }
    let units = st.amount.trim().parse::<u64>().ok().filter(|u| *u > 0);
    let error = if units.is_some_and(|u| u > asset.owner_balance) {
        Some(format!(
            "That's more than the {} you have",
            format_units(asset.owner_balance, &asset.ticker, snap.hide_figures)
        ))
    } else if !st.amount.trim().is_empty() && units.is_none() {
        Some(String::from("Tokens move in whole units"))
    } else {
        None
    };
    let available = format!(
        "You have {}",
        format_units(asset.owner_balance, &asset.ticker, snap.hide_figures)
    );
    let (_, max) = widgets::amount_full(
        ui,
        pal,
        "Amount",
        &mut st.amount,
        &asset.ticker,
        &available,
        error.as_deref(),
        true,
    );
    if max {
        st.amount = asset.owner_balance.to_string();
    }
    widgets::switch_row(
        ui,
        pal,
        &format!("Pay the fee in {}", asset.ticker),
        "Instead of XCR",
        &mut st.fee_in_asset,
    );

    let recipient = match &parsed {
        Some(Ok(p)) if matches!(p.recipient, Recipient::Pocket(_) | Recipient::Handle(_)) => {
            Some(p.recipient.clone())
        }
        _ => None,
    };
    let private_target = matches!(&parsed, Some(Ok(p)) if matches!(p.recipient, Recipient::Stealth(_) | Recipient::Remote(_)));
    if private_target {
        widgets::error(
            ui,
            pal,
            "Tokens go to an @handle or xcr1_ address, not a private address.",
        );
    }
    let (label, can) = if st.to.trim().is_empty() {
        ("Enter a recipient".to_owned(), false)
    } else if recipient.is_none() {
        ("Check the address".to_owned(), false)
    } else if st.amount.trim().is_empty() {
        ("Enter an amount".to_owned(), false)
    } else if units.is_none() {
        ("Enter whole units".to_owned(), false)
    } else if units.is_some_and(|u| u > asset.owner_balance) {
        (format!("Not enough {}", asset.ticker), false)
    } else if snap.busy.is_some() {
        ("Please wait…".to_owned(), false)
    } else {
        ("Review".to_owned(), true)
    };
    if !widgets::primary(ui, pal, &label, can).clicked() {
        return None;
    }
    let (to, units) = (recipient?, units?);
    st.amount.clear();
    let shown = format_units(units, &asset.ticker, false);
    let fee_in = if st.fee_in_asset {
        asset.ticker.as_str()
    } else {
        "XCR"
    };
    let mut r = Review::new(
        "You're sending",
        format!("Send {shown}"),
        Command::SendAsset {
            asset_id: asset.asset_id,
            ticker: asset.ticker.clone(),
            to: to.as_str().to_owned(),
            units,
            fee_in_asset: st.fee_in_asset,
        },
    )
    .hero(shown.clone())
    .summary(format!("You send {shown} to {}.", to.as_str()))
    .detail(format!("They receive {shown}."))
    .line("Fee paid in", fee_in)
    .line("Network", snap.network.label())
    .total("Total", shown)
    .first_time(first_time(snap, to.as_str()));
    r = match &to {
        Recipient::Handle(h) => r.recipient(h.clone()).line("To", h.clone()),
        _ => r.address("To", to.as_str()),
    };
    Some(r)
}
