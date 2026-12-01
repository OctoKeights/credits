//! Every component on one page, in either density and theme: the source of the snapshot
//! images in `tests/snapshots/`, and a reference for screen authors to copy from.
//!
//! `cargo run -p xcr-ui --example gallery` opens it in a window.

use egui::{Margin, Ui, Vec2};

use crate::{
    ActivityKind, ActivityRow, AmountInput, Avatar, BalanceCard, Banner, Button, Card, Change,
    Density, EmptyState, Icon, IconStyle, ListRow, Review, SegmentedControl, StatTile, StatusChip,
    Step, Stepper, TextField, TextRole, Theme, Toast, Tone, Trend, day_header, icon_button,
    review_content, section_header, sheet_handle, skeleton_row, skeleton_text, space,
};

/// What the gallery's controls hold between frames.
#[derive(Clone, Debug)]
pub struct GalleryState {
    pub hidden: bool,
    pub period: usize,
    pub trade_view: usize,
    pub amount: String,
    pub too_much: String,
    pub recipient: String,
    pub bad_recipient: String,
}

impl Default for GalleryState {
    fn default() -> Self {
        Self {
            hidden: false,
            period: 1,
            trade_view: 0,
            amount: "25.00".into(),
            too_much: "5000".into(),
            recipient: String::new(),
            bad_recipient: "xcr1_qq8v".into(),
        }
    }
}

/// Which part of the gallery to draw. The phone page is long, so its snapshots come in halves.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Part {
    #[default]
    All,
    /// Balance card to steps.
    First,
    /// Stat tiles to icons.
    Second,
}

/// Draws the whole gallery: one column on phones, two on desktop.
pub fn show(ui: &mut Ui, theme: &Theme, state: &mut GalleryState) {
    show_part(ui, theme, state, Part::All);
}

/// Draws one [`Part`] of the gallery.
pub fn show_part(ui: &mut Ui, theme: &Theme, state: &mut GalleryState, part: Part) {
    let pal = &theme.pal;
    let gutter = theme.density.gutter();
    egui::Frame::NONE
        .fill(pal.bg)
        .inner_margin(Margin::same(gutter as i8))
        .show(ui, |ui| {
            ui.spacing_mut().item_spacing = Vec2::new(space::XS, space::CARD_GAP);
            let title = theme.density.screen_title();
            let mode = if pal.is_dark { "dark" } else { "light" };
            let density = match theme.density {
                Density::Phone => "phone",
                Density::Desktop => "desktop",
            };
            let half = match part {
                Part::All => String::new(),
                Part::First => " · 1 of 2".into(),
                Part::Second => " · 2 of 2".into(),
            };
            ui.label(
                title
                    .text(format!("Credits components · {density} · {mode}{half}"))
                    .color(pal.text),
            );
            match theme.density {
                Density::Phone => {
                    ui.set_width(ui.available_width());
                    if part != Part::Second {
                        column_a(ui, theme, state);
                    }
                    if part != Part::First {
                        column_b(ui, theme, state);
                    }
                }
                Density::Desktop => {
                    stat_row(ui, theme);
                    ui.columns(2, |cols| {
                        for c in cols.iter_mut() {
                            c.spacing_mut().item_spacing = Vec2::new(space::XS, space::CARD_GAP);
                        }
                        column_a(&mut cols[0], theme, state);
                        column_b(&mut cols[1], theme, state);
                    });
                }
            }
        });
}

fn heading(ui: &mut Ui, theme: &Theme, text: &str) {
    ui.add_space(space::SM);
    section_header(ui, theme, text);
}

fn column_a(ui: &mut Ui, theme: &Theme, state: &mut GalleryState) {
    let pal = &theme.pal;

    heading(ui, theme, "Brand mark");
    ui.horizontal(|ui| {
        for size in [24.0, 48.0, 96.0] {
            crate::mark(ui, size);
            ui.add_space(space::MD);
        }
    });

    heading(ui, theme, "Balance card");
    let _ = BalanceCard::new("1,284.52", "XCR")
        .fiat("≈ $1,312.40")
        .breakdown(&[("Available", "1,034.52 XCR"), ("In vault", "250.00 XCR")])
        .show(ui, theme, &mut state.hidden);
    let mut hidden = true;
    let _ = BalanceCard::new("1,284.52", "XCR")
        .label("Hidden")
        .fiat("≈ $1,312.40")
        .actions(&[])
        .show(ui, theme, &mut hidden);

    heading(ui, theme, "Buttons");
    let _ = Button::primary("Send 25.00 XCR")
        .full_width()
        .show(ui, theme);
    let _ = Button::primary("Send")
        .blocked(Some("Enter an amount"))
        .full_width()
        .show(ui, theme);
    ui.horizontal_wrapped(|ui| {
        let _ = Button::secondary("Request")
            .icon(Icon::Request)
            .show(ui, theme);
        let _ = Button::tertiary("See details").show(ui, theme);
        let _ = Button::secondary("Not enough XCR")
            .blocked(Some("Not enough XCR"))
            .show(ui, theme);
    });
    ui.horizontal_wrapped(|ui| {
        let _ = Button::destructive("Remove contact").show(ui, theme);
        let _ = Button::destructive_confirm("Remove").show(ui, theme);
        let _ = Button::secondary("Copy")
            .icon(Icon::Copy)
            .compact()
            .show(ui, theme);
        let _ = icon_button(ui, theme, Icon::Share);
        let _ = icon_button(ui, theme, Icon::More);
    });

    heading(ui, theme, "Segmented control");
    let _ = SegmentedControl::new(&mut state.period, &["Week", "Month", "Year"]).show(ui, theme);
    let _ = SegmentedControl::new(
        &mut state.trade_view,
        &["Swap", "Orders", "Other coins", "Cash"],
    )
    .full_width()
    .show(ui, theme);

    heading(ui, theme, "Status chips");
    ui.horizontal_wrapped(|ui| {
        for chip in [
            StatusChip::pending(),
            StatusChip::confirmed(),
            StatusChip::received(),
            StatusChip::held(),
            StatusChip::cancelled(),
            StatusChip::failed(),
            StatusChip::expires("Expires in 2 h"),
        ] {
            chip.show(ui, theme);
        }
    });

    heading(ui, theme, "Banners");
    let _ = Banner::info("2 held payments to review")
        .message("They wait for you before anything moves.")
        .action("Review")
        .show(ui, theme);
    let _ = Banner::warning("Back up your recovery phrase")
        .message("Without it, nobody can restore this wallet if you lose your phone.")
        .action("Back up now")
        .show(ui, theme);
    let _ = Banner::danger("This address doesn't match the request")
        .message("The last group differs from the one @maria sent.")
        .action("Check again")
        .show(ui, theme);
    let _ = Banner::new(Tone::Success, "Vault withdrawal ready on Thu").show(ui, theme);

    heading(ui, theme, "Card, list rows");
    let _ = Card::new()
        .title("Holdings")
        .action("See all")
        .show(ui, theme, |ui| {
            ui.spacing_mut().item_spacing.y = 0.0;
            let _ = ListRow::new("Credits")
                .avatar(Avatar::Token("XCR".into()))
                .subtitle("XCR")
                .value("1,284.52")
                .detail("$1,312.40")
                .show(ui, theme);
            let _ = ListRow::new("US Dollar Coin")
                .avatar(Avatar::Token("USDC".into()))
                .subtitle("USDC")
                .value("310.00")
                .detail("$310.00")
                .show(ui, theme);
            let _ = ListRow::new("Maria Okafor")
                .avatar(Avatar::Person("@maria".into()))
                .subtitle("@maria · paid 3 times")
                .chevron()
                .show(ui, theme);
            let _ = ListRow::new("Safety Vault")
                .avatar(Avatar::Icon(Icon::Vault, Tone::Info))
                .subtitle("24-hour withdrawals")
                .value("250.00 XCR")
                .chip(StatusChip::new(Tone::Warning, Icon::Pending, "Unlocks Thu"))
                .chevron()
                .show(ui, theme);
        });

    heading(ui, theme, "Activity");
    let _ = Card::new().show(ui, theme, |ui| {
        ui.spacing_mut().item_spacing.y = 0.0;
        day_header(ui, theme, "Today");
        let _ = ActivityRow::new(
            ActivityKind::Received,
            "Received from @sam",
            "14:02",
            "+25.00 XCR",
        )
        .show(ui, theme);
        let _ = ActivityRow::new(
            ActivityKind::Swapped,
            "Swap XCR → USDC",
            "11:40",
            "−100.00 XCR",
        )
        .status(StatusChip::pending())
        .show(ui, theme);
        let _ = ActivityRow::new(ActivityKind::Held, "Sent to @maria", "09:15", "−12.50 XCR")
            .status(StatusChip::held())
            .show(ui, theme);
        day_header(ui, theme, "Mon 30 Nov");
        let _ = ActivityRow::new(
            ActivityKind::Sent,
            "Sent to Corner Bakery",
            "18:22",
            "−4.20 XCR",
        )
        .show(ui, theme);
        let _ = ActivityRow::new(
            ActivityKind::Failed,
            "Sent to xcr1_9f3k…h2ma",
            "17:03",
            "−50.00 XCR",
        )
        .status(StatusChip::failed())
        .show(ui, theme);
    });

    heading(ui, theme, "Steps");
    let _ = Card::new()
        .title("Buy XCR with a bank transfer")
        .show(ui, theme, |ui| {
            let _ = Stepper::new(
                &[
                    Step {
                        title: "Order matched",
                        detail: "A seller accepted your price.",
                        actor: "The network",
                    },
                    Step {
                        title: "Send the bank transfer",
                        detail: "Pay $250.00 to the seller's account, then mark it as paid.",
                        actor: "You",
                    },
                    Step {
                        title: "Seller confirms",
                        detail: "The seller checks their bank and releases the XCR.",
                        actor: "The seller",
                    },
                    Step {
                        title: "XCR arrives",
                        detail: "245.10 XCR lands in your wallet.",
                        actor: "The network",
                    },
                ],
                1,
            )
            .show(ui, theme);
        });
    let _ = pal;
}

fn column_b(ui: &mut Ui, theme: &Theme, state: &mut GalleryState) {
    let pal = &theme.pal;

    if theme.density == Density::Phone {
        heading(ui, theme, "Stat tiles");
        stat_tile_portfolio(ui, theme);
        let _ = StatTile::new("Earned this week", "18.40")
            .unit("XCR")
            .change(Change::new(Trend::Down, "Down 2.1% on last week"))
            .icon(Icon::Earn, Tone::Success)
            .show(ui, theme);
    }

    heading(ui, theme, "Amount input");
    let _ = AmountInput::new("Amount", &mut state.amount, "XCR")
        .converted("≈ $25.40")
        .switch_to("USD")
        .max()
        .available("Available: 1,034.52 XCR")
        .show(ui, theme);
    let _ = AmountInput::new("Amount to pledge", &mut state.too_much, "XCR")
        .converted("≈ $5,081.00")
        .max()
        .error(Some("That's more than the 1,034.52 XCR you have"))
        .show(ui, theme);

    heading(ui, theme, "Text fields");
    let _ = TextField::new("Recipient", &mut state.recipient)
        .hint("@handle, address or payment request")
        .helper("Paste, scan, or pick a contact.")
        .show(ui, theme);
    let _ = TextField::new("Address", &mut state.bad_recipient)
        .mono()
        .error(Some(
            "This address is too short. Check you copied all of it.",
        ))
        .show(ui, theme);

    heading(ui, theme, "Review sheet");
    pal.sheet().show(ui, |ui| {
        ui.set_width(ui.available_width());
        if theme.density == Density::Phone {
            sheet_handle(ui, theme);
        }
        ui.label(TextRole::Title2.text("Review").color(pal.text));
        ui.add_space(space::XS);
        let _ = review_content(
            ui,
            theme,
            &Review {
                summary: "You send 25.00 XCR to @maria.",
                detail: Some("She receives 25.00 XCR."),
                recipient: Some("@maria"),
                address: "xcr1_qq8vf3k7m2h9x4c6t0w5n8r1y3j2l7p9d4s6a8z0e2uh2ma",
                lines: &[("Amount", "25.00 XCR"), ("Network fee", "0.01 XCR")],
                total: ("Total", "25.01 XCR"),
                first_time: true,
            },
        );
        ui.add_space(space::MD);
        let _ = Button::primary("Hold to send")
            .icon(Icon::Biometric)
            .full_width()
            .show(ui, theme);
        let _ = Button::tertiary("Cancel").full_width().show(ui, theme);
    });

    heading(ui, theme, "Empty state");
    let _ = Card::new().show(ui, theme, |ui| {
        let _ = EmptyState::new(
            Icon::Activity,
            "No activity yet",
            "Payments you send and receive show up here.",
        )
        .action("Receive XCR")
        .show(ui, theme);
    });

    heading(ui, theme, "Loading");
    let _ = Card::new().show(ui, theme, |ui| {
        ui.spacing_mut().item_spacing.y = 0.0;
        let _ = skeleton_text(ui, theme, TextRole::Headline, 120.0);
        let _ = skeleton_row(ui, theme);
        let _ = skeleton_row(ui, theme);
    });

    heading(ui, theme, "Toast");
    let _ = Toast::new("Sent 25.00 XCR to @maria")
        .action("Undo")
        .show(ui, theme);

    heading(ui, theme, "Icons");
    let _ = Card::new().show(ui, theme, |ui| {
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing = Vec2::splat(space::SM);
            let size = theme.density.icon();
            for icon in Icon::ALL {
                ui.label(icon.text(size, IconStyle::Regular).color(pal.text))
                    .on_hover_text(icon.label());
            }
        });
        ui.add_space(space::XS);
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing = Vec2::splat(space::SM);
            for icon in [Icon::Home, Icon::Pay, Icon::Trade, Icon::Grow, Icon::You] {
                ui.label(icon.text(24.0, IconStyle::Fill).color(pal.primary));
                ui.label(icon.text(24.0, IconStyle::Regular).color(pal.text_muted));
            }
        });
    });
}

fn stat_tile_portfolio(ui: &mut Ui, theme: &Theme) {
    let _ = StatTile::new("Portfolio", "1,594.52")
        .unit("XCR")
        .change(Change::new(Trend::Up, "Up 4.2% this week"))
        .sparkline(&[12.0, 13.5, 13.1, 14.8, 14.2, 15.9, 16.4, 16.1, 17.3])
        .icon(Icon::Wallet, Tone::Info)
        .show(ui, theme);
}

/// The desktop overview row: four stat tiles.
fn stat_row(ui: &mut Ui, theme: &Theme) {
    ui.add_space(space::SM);
    ui.columns(4, |cols| {
        stat_tile_portfolio(&mut cols[0], theme);
        let _ = StatTile::new("Available", "1,034.52")
            .unit("XCR")
            .change(Change::new(Trend::Flat, "No change today"))
            .icon(Icon::Coins, Tone::Neutral)
            .show(&mut cols[1], theme);
        let _ = StatTile::new("In vault", "250.00")
            .unit("XCR")
            .change(Change::new(Trend::Flat, "Unlocks Thu"))
            .icon(Icon::Vault, Tone::Warning)
            .show(&mut cols[2], theme);
        let _ = StatTile::new("Earned this week", "18.40")
            .unit("XCR")
            .change(Change::new(Trend::Down, "Down 2.1% on last week"))
            .icon(Icon::Earn, Tone::Success)
            .show(&mut cols[3], theme);
    });
}
