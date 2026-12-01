//! Receipts, refunds and reserves under the Send tab: a shop sees a customer's travel-rule
//! details and refunds only through the review sheet, and a reserves check shows its verdict.

use egui_kittest::Harness;
use egui_kittest::kittest::Queryable;
use xcr_cli::merchant::{ReceiptRow, ReservesCheck};
use xcr_mobile::Insets;
use xcr_mobile::core::demo::demo_snapshot;
use xcr_mobile::core::{Appearance, Controller, Snapshot};
use xcr_mobile::ui::{MerchantScreen, MobileApp};
use xcr_types::{Amount, Hash32};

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

fn with_receipt() -> Snapshot {
    let mut snap = demo_snapshot(Appearance::Light);
    snap.merchant.receipts = vec![ReceiptRow {
        id: Hash32([7; 32]),
        invoice: "POS-21".into(),
        amount: Amount::from_credits(5).unwrap(),
        received_unix: 1_800_000_000,
        payer: "xcr1_0a0b0c0d0e0f".into(),
        confirmed: true,
        can_refund: true,
        refunded: Amount::ZERO,
        travel_rule: "Alice Citizen to Example Exchange".into(),
        ivms101_json: "{}".into(),
    }];
    snap
}

#[test]
fn a_shop_sees_travel_rule_details_and_refunds_through_the_review() {
    let mut h = harness(with_receipt(), MerchantScreen::Receipts);
    assert!(
        h.query_by_label("Travel rule: Alice Citizen to Example Exchange")
            .is_some()
    );
    h.get_by_label("Refund").click();
    h.run();
    h.get_by_label("Review refund").click();
    h.run();
    assert!(
        h.query_by_label("You're refunding").is_some(),
        "no review sheet"
    );
    assert!(
        h.query_all_by_label("A return address takes one refund. Refunds can't be undone.")
            .next()
            .is_some()
    );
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
        h.query_all_by_label("Example Exchange holds at least what it owes its customers.")
            .next()
            .is_some()
    );
}

#[test]
fn paying_an_exchange_link_asks_for_travel_rule_details() {
    let snap = demo_snapshot(Appearance::Light);
    let ctx = egui::Context::default();
    let mut app = MobileApp::new(&ctx, Controller::offline(snap));
    app.open_merchant(MerchantScreen::Pay);
    let mut h = Harness::builder()
        .with_size(egui::vec2(393.0, 3000.0))
        .build_state(
            |ctx, app: &mut MobileApp| app.ui(ctx, Insets::default(), false),
            app,
        );
    h.run();
    assert!(h.query_by_label("Paste a link or address").is_some());
    assert!(h.query_by_label("Your details").is_none());
}
