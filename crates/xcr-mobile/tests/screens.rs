//! Every screen of the demo wallet at iPhone size, in light and dark.
//!
//! `every_screen_draws` runs on every `cargo test`: it drives each screen through the harness
//! (no GPU needed), so a screen that panics or loses its tab bar fails the build.
//!
//! `screen_snapshots` renders the top-level screens and the send review sheet with wgpu and
//! compares them with the PNGs in `tests/snapshots/`. Pixels differ a little between GPUs, so
//! it's opt-in:
//!
//! ```text
//! cargo test -p xcr-mobile --test screens -- --ignored                     # compare
//! UPDATE_SNAPSHOTS=1 cargo test -p xcr-mobile --test screens -- --ignored  # refresh the PNGs
//! ```
//!
//! `render_all_screens` (also ignored) writes every screen, including the deeper ones, to
//! `XCR_SCREENS_DIR` (default `target/screens`) for reviewing a change.

use egui_kittest::Harness;
use egui_kittest::kittest::Queryable;
use xcr_mobile::Insets;
use xcr_mobile::core::demo::demo_snapshot;
use xcr_mobile::core::{Appearance, Controller, Snapshot};
use xcr_mobile::ui::{
    FamilySection, MerchantScreen, MobileApp, OfflineSection, PaymentsScreen, Route,
    SafeguardsSection, Tab, TogetherSection, TradeScreen,
};

/// An iPhone-like viewport with a notch and home indicator.
const SIZE: egui::Vec2 = egui::vec2(393.0, 852.0);
const INSETS: Insets = Insets {
    top: 47.0,
    bottom: 34.0,
    left: 0.0,
    right: 0.0,
};

type Setup = fn(&mut MobileApp);

/// The top-level screens and the send review: committed snapshots.
const TOP: &[(&str, Setup)] = &[
    ("home", |a| a.set_tab(Tab::Home)),
    ("pay", |a| a.open_send()),
    ("pay_receive", |a| a.open_receive()),
    ("trade", |a| a.open_trade(TradeScreen::Swap)),
    ("trade_orders", |a| a.open_trade(TradeScreen::Orders)),
    ("grow", |a| a.set_tab(Tab::Grow)),
    ("grow_vault", |a| a.open_vault()),
    ("grow_mining", |a| a.open_mining()),
    ("you", |a| a.set_tab(Tab::You)),
    ("review", |a| {
        a.open_send();
        a.show_sample_review();
    }),
    ("review_cancel", |a| {
        a.open_send();
        a.show_sample_cancellable_review();
    }),
];

/// Pushed screens and flows, drawn by `every_screen_draws` and written by
/// `render_all_screens`.
const DEEPER: &[(&str, Setup)] = &[
    ("activity", |a| a.open(Route::Activity)),
    ("backup", |a| a.open(Route::Backup)),
    ("handle", |a| a.open(Route::Handle)),
    ("together", |a| a.open_together(TogetherSection::Held)),
    ("together-pledges", |a| {
        a.open_together(TogetherSection::Pledges)
    }),
    ("together-burn", |a| a.open_together(TogetherSection::Burn)),
    ("together-polls", |a| {
        a.open_together(TogetherSection::Polls)
    }),
    ("ownership", |a| a.open(Route::Ownership)),
    ("family", |a| a.open_family(FamilySection::Children)),
    ("family-mine", |a| a.open_family(FamilySection::Mine)),
    ("security", |a| a.open(Route::Security)),
    ("security-contacts", |a| {
        a.open_safeguards(SafeguardsSection::Contacts)
    }),
    ("security-envelopes", |a| {
        a.open_safeguards(SafeguardsSection::Envelopes)
    }),
    ("security-duress", |a| {
        a.open_safeguards(SafeguardsSection::Duress)
    }),
    ("security-vault", |a| {
        a.open_safeguards(SafeguardsSection::Vault)
    }),
    ("security-legacy", |a| {
        a.open_safeguards(SafeguardsSection::Legacy)
    }),
    ("security-shamir", |a| {
        a.open_safeguards(SafeguardsSection::Shamir)
    }),
    ("offline", |a| a.open_offline(OfflineSection::Pay)),
    ("offline-get-paid", |a| {
        a.open_offline(OfflineSection::GetPaid)
    }),
    ("offline-send-later", |a| {
        a.open_offline(OfflineSection::SendLater)
    }),
    ("offline-pass-on", |a| {
        a.open_offline(OfflineSection::PassOn)
    }),
    ("merchant", |a| a.open_merchant(MerchantScreen::Pay)),
    ("merchant-receipts", |a| {
        a.open_merchant(MerchantScreen::Receipts)
    }),
    ("merchant-reserves", |a| {
        a.open_merchant(MerchantScreen::Reserves)
    }),
    ("connectivity", |a| a.open(Route::Connectivity)),
    ("settings", |a| a.open(Route::Settings)),
    ("advanced", |a| {
        a.open_ownership_proof("ExampleX withdrawal 4f1c")
    }),
    ("licences", |a| a.open_licences()),
    ("trade-bundle", |a| a.open_trade(TradeScreen::Bundle)),
    ("coins", |a| a.open_trade(TradeScreen::CoinOffers)),
    ("coins-make", |a| a.open_trade(TradeScreen::MakeCoinOffer)),
    ("coins-mine", |a| a.open_trade(TradeScreen::MySwaps)),
    ("cash", |a| a.open_trade(TradeScreen::BuyForCash)),
    ("cash-sell", |a| a.open_trade(TradeScreen::SellForCash)),
    ("cash-trades", |a| a.open_trade(TradeScreen::CashTrades)),
    ("pay-keys", |a| a.open_payments(PaymentsScreen::LimitedKeys)),
    ("pay-covered", |a| {
        a.open_payments(PaymentsScreen::CoveredFees)
    }),
    ("pay-presigned", |a| {
        a.open_payments(PaymentsScreen::Presigned)
    }),
    ("pay-buttons", |a| {
        a.open_payments(PaymentsScreen::PayButtons)
    }),
    ("pay-local", |a| {
        a.open_payments(PaymentsScreen::LocalCurrency)
    }),
];

fn mode(appearance: Appearance) -> &'static str {
    match appearance {
        Appearance::Dark => "dark",
        _ => "light",
    }
}

fn harness(
    snap: Snapshot,
    setup: impl FnOnce(&mut MobileApp),
    height: f32,
    gpu: bool,
) -> Harness<'static, MobileApp> {
    let ctx = egui::Context::default();
    let mut app = MobileApp::new(&ctx, Controller::offline(snap));
    setup(&mut app);
    let mut b = Harness::builder()
        .with_size(egui::vec2(SIZE.x, height))
        .with_pixels_per_point(2.0)
        // The review sheet measures itself over a few frames before it settles.
        .with_max_steps(16);
    if gpu {
        b = b.wgpu();
    }
    let mut h = b.build_state(|ctx, app: &mut MobileApp| app.ui(ctx, INSETS, false), app);
    h.run();
    h
}

/// The unlock screens and first run, as snapshots of their own.
fn welcome(appearance: Appearance) -> Snapshot {
    Snapshot {
        appearance,
        ..Snapshot::default()
    }
}

fn locked(appearance: Appearance) -> Snapshot {
    Snapshot {
        initialized: true,
        locked: true,
        appearance,
        ..Snapshot::default()
    }
}

#[test]
fn every_screen_draws() {
    for appearance in [Appearance::Light, Appearance::Dark] {
        for (name, setup) in TOP.iter().chain(DEEPER) {
            let h = harness(demo_snapshot(appearance), setup, SIZE.y, false);
            let top_level = !h.state().route().is_some() && !name.starts_with("review");
            if top_level {
                for tab in Tab::ALL {
                    assert!(
                        h.query_all_by_label(tab.label()).next().is_some(),
                        "{name}: no {} in the tab bar",
                        tab.label()
                    );
                }
            }
        }
        let h = harness(welcome(appearance), |_| {}, SIZE.y, false);
        assert!(h.query_by_label("Next").is_some(), "no first-run screens");
        let h = harness(locked(appearance), |_| {}, SIZE.y, false);
        assert!(h.query_by_label("Passcode").is_some(), "no unlock screen");
    }
}

#[test]
fn the_review_sheet_says_what_happens_in_plain_words() {
    let h = harness(
        demo_snapshot(Appearance::Light),
        |a| {
            a.open_send();
            a.show_sample_review();
        },
        SIZE.y,
        false,
    );
    assert!(
        h.query_by_label("You send 25.00 XCR to this address.")
            .is_some()
    );
    assert!(h.query_by_label("Cancel").is_some());
    assert!(h.query_by_label("Press and hold to confirm").is_some());
}

#[test]
#[ignore = "renders with the GPU; run with --ignored"]
fn screen_snapshots() {
    let mut errors = egui_kittest::SnapshotResults::new();
    for appearance in [Appearance::Light, Appearance::Dark] {
        let m = mode(appearance);
        for (name, setup) in TOP {
            let mut h = harness(demo_snapshot(appearance), setup, SIZE.y, true);
            errors.add(h.try_snapshot(&format!("{name}_{m}")));
        }
        let mut h = harness(welcome(appearance), |_| {}, SIZE.y, true);
        errors.add(h.try_snapshot(&format!("welcome_{m}")));
        let mut h = harness(locked(appearance), |_| {}, SIZE.y, true);
        errors.add(h.try_snapshot(&format!("unlock_{m}")));
    }
    errors.unwrap();
}

#[test]
#[ignore = "renders with the GPU; run with --ignored"]
fn render_all_screens() {
    let dir = std::path::PathBuf::from(
        std::env::var("XCR_SCREENS_DIR").unwrap_or_else(|_| "target/screens".into()),
    );
    std::fs::create_dir_all(&dir).unwrap();
    let save = |h: &mut Harness<'static, MobileApp>, name: &str| {
        h.render()
            .expect("render")
            .save(dir.join(format!("{name}.png")))
            .unwrap();
    };
    for appearance in [Appearance::Light, Appearance::Dark] {
        let m = mode(appearance);
        for (name, setup) in TOP.iter().chain(DEEPER) {
            // Tall enough to show the whole screen.
            let mut h = harness(demo_snapshot(appearance), setup, 1900.0, true);
            save(&mut h, &format!("{name}-{m}"));
        }
        let mut h = harness(welcome(appearance), |_| {}, SIZE.y, true);
        save(&mut h, &format!("welcome-{m}"));
        let mut h = harness(locked(appearance), |_| {}, SIZE.y, true);
        save(&mut h, &format!("unlock-{m}"));
        let face_id = Snapshot {
            biometric: Some(xcr_mobile::core::Biometric::FaceId),
            biometric_unlock: true,
            ..locked(appearance)
        };
        let mut h = harness(face_id, |_| {}, SIZE.y, true);
        save(&mut h, &format!("unlock-faceid-{m}"));
        // "Move to a new wallet": a wallet from an earlier build, then the new words.
        let mut h = harness(
            Snapshot {
                seed_outdated: true,
                ..demo_snapshot(appearance)
            },
            |_| {},
            1400.0,
            true,
        );
        save(&mut h, &format!("move-start-{m}"));
        let mut h = harness(
            Snapshot {
                seed_outdated: true,
                wallet_move: xcr_mobile::core::WalletMove::Ready {
                    words: xcr_sdk::encode_mnemonic_24(&[7u8; 32]),
                    new_short: String::from("xcr1_5eed9a2c"),
                },
                ..demo_snapshot(appearance)
            },
            |_| {},
            1900.0,
            true,
        );
        save(&mut h, &format!("move-words-{m}"));
    }
}
