//! Exchange reserves under the Send tab: a reserves check shows its verdict.

use egui_kittest::Harness;
use egui_kittest::kittest::Queryable;
use xcr_cli::merchant::ReservesCheck;
use xcr_mobile::Insets;
use xcr_mobile::core::demo::demo_snapshot;
use xcr_mobile::core::{Appearance, Controller, Snapshot};
use xcr_mobile::ui::{MerchantScreen, MobileApp};
use xcr_types::Amount;

fn harness(snap: Snapshot, section: MerchantScreen) -> Harness<'static, MobileApp> {
    let ctx = egui::Context::default();
    let mut app = MobileApp::new(&ctx, Controller::offline(snap));
    app.open_merchant(section);
    let mut h = Harness::builder()
        .with_size(egui::vec2(393.0, 3000.0))
        .build_state(
            |ctx, app: &mut MobileApp| app.ui(ctx, Insets::default(), false),
            app,
        );
    h.run();
    h
}

#[test]
fn a_reserves_check_shows_its_verdict() {
    let mut snap = demo_snapshot(Appearance::Light);
    snap.merchant.reserves = Some(ReservesCheck {
        ok: true,
        label: "Example Exchange".into(),
        as_of_unix: 1_800_000_000,
        entries: 8,
        asset_total: Amount::from_credits(20).unwrap(),
        asset_total_now: Amount::from_credits(20).unwrap(),
        addresses: vec!["xcr1_0a0b0c0d0e0f".into()],
        your_balance: Some(Amount::from_credits(12).unwrap()),
        message: "Example Exchange holds at least what it owes its customers.".into(),
    });
    let h = harness(snap, MerchantScreen::Reserves);
    assert!(
        h.query_by_label("Example Exchange holds at least what it owes its customers.")
            .is_some()
    );
}
