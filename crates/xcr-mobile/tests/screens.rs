//! Renders every screen of the demo wallet to PNG at phone size, in light and dark.
//!
//! Needs a GPU, so it's ignored by default:
//!
//! ```text
//! XCR_SCREENS_DIR=target/screens cargo test -p xcr-mobile --test screens -- --ignored
//! ```

use egui_kittest::Harness;
use xcr_mobile::Insets;
use xcr_mobile::core::demo::demo_snapshot;
use xcr_mobile::core::{Appearance, Controller, Snapshot};
use xcr_mobile::ui::{FamilySection, MobileApp, PaymentsScreen, Tab, TogetherSection, TradeScreen};

/// An iPhone-like viewport with a notch and home indicator.
const SIZE: egui::Vec2 = egui::vec2(393.0, 852.0);
const INSETS: Insets = Insets {
    top: 47.0,
    bottom: 34.0,
    left: 0.0,
    right: 0.0,
};

/// A camera looking at a QR code that can't be read (it's mirrored), so the scanner stays open.
fn unreadable_camera() -> std::sync::Arc<dyn xcr_mobile::core::Camera> {
    let cam = xcr_mobile::core::StillCamera::showing_qr("xcr:@maya.xcr?chips=2500").unwrap();
    let f = cam.frame();
    let mut data = f.data.as_ref().clone();
    for row in data.chunks_mut(f.width) {
        row.reverse();
    }
    std::sync::Arc::new(xcr_mobile::core::StillCamera::new(
        xcr_mobile::core::GrayFrame {
            data: std::sync::Arc::new(data),
            ..f
        },
    ))
}

fn render(snap: Snapshot, setup: impl FnOnce(&mut MobileApp), path: &std::path::Path) {
    let ctx = egui::Context::default();
    let mut app = MobileApp::new(&ctx, Controller::offline(snap));
    setup(&mut app);
    let mut harness = Harness::builder()
        .with_size(SIZE)
        .with_pixels_per_point(2.0)
        .build_state(|ctx, app: &mut MobileApp| app.ui(ctx, INSETS, false), app);
    harness.run();
    harness.render().expect("render").save(path).unwrap();
}

#[test]
#[ignore = "renders with the GPU; run with --ignored"]
fn render_all_screens() {
    let dir = std::path::PathBuf::from(
        std::env::var("XCR_SCREENS_DIR").unwrap_or_else(|_| "target/screens".into()),
    );
    std::fs::create_dir_all(&dir).unwrap();

    for (appearance, mode) in [(Appearance::Light, "light"), (Appearance::Dark, "dark")] {
        for (tab, name) in [
            (Tab::Wallet, "wallet"),
            (Tab::Send, "send"),
            (Tab::Receive, "receive"),
            (Tab::Trade, "swap"),
            (Tab::Invest, "invest"),
            (Tab::Settings, "settings"),
        ] {
            render(
                demo_snapshot(appearance),
                |app| app.set_tab(tab),
                &dir.join(format!("{name}-{mode}.png")),
            );
        }
        for (screen, name) in [
            (TradeScreen::CoinOffers, "coins"),
            (TradeScreen::MakeCoinOffer, "coins-make"),
            (TradeScreen::MySwaps, "coins-mine"),
            (TradeScreen::BuyForCash, "cash"),
            (TradeScreen::SellForCash, "cash-sell"),
            (TradeScreen::CashTrades, "cash-trades"),
        ] {
            render(
                demo_snapshot(appearance),
                |app| app.open_trade(screen),
                &dir.join(format!("{name}-{mode}.png")),
            );
        }
        // "More ways to pay" under Send, on a tall screen so the open section shows.
        for (screen, name) in [
            (PaymentsScreen::LimitedKeys, "pay-keys"),
            (PaymentsScreen::CoveredFees, "pay-covered"),
            (PaymentsScreen::Presigned, "pay-presigned"),
            (PaymentsScreen::PayButtons, "pay-buttons"),
            (PaymentsScreen::LocalCurrency, "pay-local"),
        ] {
            let ctx = egui::Context::default();
            let mut app = MobileApp::new(&ctx, Controller::offline(demo_snapshot(appearance)));
            app.open_payments(screen);
            let mut harness = Harness::builder()
                .with_size(egui::vec2(SIZE.x, 1900.0))
                .with_pixels_per_point(2.0)
                .build_state(|ctx, app: &mut MobileApp| app.ui(ctx, INSETS, false), app);
            harness.run();
            harness
                .render()
                .expect("render")
                .save(dir.join(format!("{name}-{mode}.png")))
                .unwrap();
        }
        render(
            demo_snapshot(appearance),
            |app| {
                app.set_tab(Tab::Send);
                app.show_sample_review();
            },
            &dir.join(format!("review-{mode}.png")),
        );
        render(
            demo_snapshot(appearance),
            |app| {
                app.set_tab(Tab::Send);
                app.show_sample_cancellable_review();
            },
            &dir.join(format!("review-cancel-{mode}.png")),
        );
        let fresh = Snapshot {
            appearance,
            ..Snapshot::default()
        };
        render(fresh, |_| {}, &dir.join(format!("welcome-{mode}.png")));
        // The scanner, with a live frame on screen.
        {
            let ctx = egui::Context::default();
            let mut app = MobileApp::new(&ctx, Controller::offline(demo_snapshot(appearance)));
            app.set_camera(Some(unreadable_camera()));
            let mut harness = Harness::builder()
                .with_size(SIZE)
                .with_pixels_per_point(2.0)
                .build_state(|ctx, app: &mut MobileApp| app.ui(ctx, INSETS, false), app);
            harness.state_mut().open_scanner(&ctx);
            for _ in 0..20 {
                harness.step();
                std::thread::sleep(std::time::Duration::from_millis(15));
            }
            harness
                .render()
                .expect("render")
                .save(dir.join(format!("scan-{mode}.png")))
                .unwrap();
        }
        // Earn: phone mining while charging, a tall shot.
        {
            let ctx = egui::Context::default();
            let mut app = MobileApp::new(&ctx, Controller::offline(demo_snapshot(appearance)));
            app.set_tab(Tab::Earn);
            let mut harness = Harness::builder()
                .with_size(egui::vec2(SIZE.x, 1500.0))
                .with_pixels_per_point(2.0)
                .build_state(|ctx, app: &mut MobileApp| app.ui(ctx, INSETS, false), app);
            harness.run();
            harness
                .render()
                .expect("render")
                .save(dir.join(format!("earn-{mode}.png")))
                .unwrap();
        }
        // Together: held payments, group pledges, burn receipts and polls, each a tall shot.
        for (section, name) in [
            (TogetherSection::Held, "together-held"),
            (TogetherSection::Pledges, "together-pledges"),
            (TogetherSection::Burn, "together-burn"),
            (TogetherSection::Polls, "together-polls"),
        ] {
            let ctx = egui::Context::default();
            let mut app = MobileApp::new(&ctx, Controller::offline(demo_snapshot(appearance)));
            app.open_together(section);
            let mut harness = Harness::builder()
                .with_size(egui::vec2(SIZE.x, 1700.0))
                .with_pixels_per_point(2.0)
                .build_state(|ctx, app: &mut MobileApp| app.ui(ctx, INSETS, false), app);
            harness.run();
            harness
                .render()
                .expect("render")
                .save(dir.join(format!("{name}-{mode}.png")))
                .unwrap();
        }
        // Family Pockets: a parent's view of a child's pocket, and joining as a child.
        for (section, name) in [
            (FamilySection::Children, "family-children"),
            (FamilySection::Mine, "family-mine"),
        ] {
            let ctx = egui::Context::default();
            let mut app = MobileApp::new(&ctx, Controller::offline(demo_snapshot(appearance)));
            app.open_family(section);
            let mut harness = Harness::builder()
                .with_size(egui::vec2(SIZE.x, 1700.0))
                .with_pixels_per_point(2.0)
                .build_state(|ctx, app: &mut MobileApp| app.ui(ctx, INSETS, false), app);
            harness.run();
            harness
                .render()
                .expect("render")
                .save(dir.join(format!("{name}-{mode}.png")))
                .unwrap();
        }
        // Settings scrolled to "Prove you own this wallet", open with a challenge filled in.
        {
            let ctx = egui::Context::default();
            let mut app = MobileApp::new(&ctx, Controller::offline(demo_snapshot(appearance)));
            app.open_ownership_proof("ExampleX withdrawal 4f1c");
            let mut harness = Harness::builder()
                .with_size(egui::vec2(SIZE.x, 1900.0))
                .with_pixels_per_point(2.0)
                .build_state(|ctx, app: &mut MobileApp| app.ui(ctx, INSETS, false), app);
            harness.run();
            harness
                .render()
                .expect("render")
                .save(dir.join(format!("settings-proof-{mode}.png")))
                .unwrap();
        }
        // Settings with "Open-source licences" open, listing every library.
        {
            let ctx = egui::Context::default();
            let mut app = MobileApp::new(&ctx, Controller::offline(demo_snapshot(appearance)));
            app.open_licences();
            let mut harness = Harness::builder()
                .with_size(egui::vec2(SIZE.x, 4200.0))
                .with_pixels_per_point(1.0)
                .build_state(|ctx, app: &mut MobileApp| app.ui(ctx, INSETS, false), app);
            harness.run();
            harness
                .render()
                .expect("render")
                .save(dir.join(format!("settings-licences-{mode}.png")))
                .unwrap();
        }
        // "Move to a new wallet": a wallet from an earlier build, then the new words.
        render(
            Snapshot {
                seed_outdated: true,
                ..demo_snapshot(appearance)
            },
            |_| {},
            &dir.join(format!("move-start-{mode}.png")),
        );
        render(
            Snapshot {
                seed_outdated: true,
                wallet_move: xcr_mobile::core::WalletMove::Ready {
                    words: xcr_sdk::encode_mnemonic_24(&[7u8; 32]),
                    new_short: String::from("xcr1_5eed9a2c"),
                },
                ..demo_snapshot(appearance)
            },
            |_| {},
            &dir.join(format!("move-words-{mode}.png")),
        );
        let locked = Snapshot {
            initialized: true,
            locked: true,
            appearance,
            ..Snapshot::default()
        };
        render(locked, |_| {}, &dir.join(format!("unlock-{mode}.png")));
        let face_id = Snapshot {
            initialized: true,
            locked: true,
            appearance,
            biometric: Some(xcr_mobile::core::Biometric::FaceId),
            biometric_unlock: true,
            ..Snapshot::default()
        };
        render(
            face_id,
            |_| {},
            &dir.join(format!("unlock-faceid-{mode}.png")),
        );
    }
}
