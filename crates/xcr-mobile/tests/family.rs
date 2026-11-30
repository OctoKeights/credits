//! Family Pockets and the vault guardian key on the phone: the parent sees a child's spending,
//! and nothing that signs happens without the review sheet.

use egui_kittest::Harness;
use egui_kittest::kittest::Queryable;
use xcr_cli::family::PocketView;
use xcr_cli::guardian::{GuardianStatus, GuardianView};
use xcr_mobile::Insets;
use xcr_mobile::core::demo::demo_snapshot;
use xcr_mobile::core::{Appearance, Controller, Snapshot};
use xcr_mobile::ui::{FamilySection, MobileApp, Tab};
use xcr_sdk::guardian_keys::GuardianRecord;
use xcr_types::Hash32;

fn harness(snap: Snapshot, setup: impl FnOnce(&mut MobileApp)) -> Harness<'static, MobileApp> {
    let ctx = egui::Context::default();
    let mut app = MobileApp::new(&ctx, Controller::offline(snap));
    setup(&mut app);
    let mut h = Harness::builder()
        .with_size(egui::vec2(393.0, 2400.0))
        .build_state(
            |ctx, app: &mut MobileApp| app.ui(ctx, Insets::default(), false),
            app,
        );
    h.run();
    h
}

#[test]
fn a_parent_sees_the_spending_and_ending_needs_the_review() {
    let h = harness(demo_snapshot(Appearance::Light), |app| {
        app.open_family(FamilySection::Children)
    });
    assert!(h.query_by_label("Maya").is_some());
    assert!(
        h.query_by_label_contains("Spent 7.001 XCR of 20.00 XCR")
            .is_some()
    );
    assert!(h.query_by_label_contains("4.50 XCR to xcr1_").is_some());
    let mut h = h;
    h.get_by_label("End pocket").click();
    h.run();
    assert!(
        h.query_by_label("You're ending a Family Pocket").is_some(),
        "no review sheet"
    );
}

#[test]
fn a_child_sees_what_is_left_and_joins_when_it_has_no_pocket() {
    let mut snap = demo_snapshot(Appearance::Light);
    let mut mine: PocketView = snap.family.children[0].clone();
    mine.name = "From xcr1_3d3d3d3d3d3d".into();
    snap.family.my_pocket = Some(mine);
    let h = harness(snap.clone(), |app| app.open_family(FamilySection::Mine));
    assert!(h.query_by_label("Left to spend").is_some());
    assert!(h.query_by_label("Enter who you're paying").is_some());

    snap.family.my_pocket = None;
    let h = harness(snap, |app| app.open_family(FamilySection::Mine));
    assert!(h.query_by_label("Make join code").is_some());
}

#[test]
fn registering_a_fresh_guardian_key_needs_the_review_and_a_strange_key_warns() {
    let mut snap = demo_snapshot(Appearance::Light);
    snap.guardian = GuardianView {
        status: GuardianStatus::NotOnThisDevice { generation: 1 },
        record: Some(GuardianRecord {
            generation: 1,
            root: Hash32([5; 32]),
            active_from_unix: 1_900_000_000,
            previous_root: Hash32::ZERO,
        }),
    };
    let mut h = harness(snap.clone(), |app| app.set_tab(Tab::Settings));
    h.get_by_label("Register a fresh guardian key").click();
    h.run();
    assert!(
        h.query_by_label("You're registering a fresh guardian key")
            .is_some()
    );
    assert!(h.query_by_label("Guardian key 2").is_some());

    snap.guardian.status = GuardianStatus::WaitingFromElsewhere {
        generation: 2,
        active_from_unix: 1_900_086_400,
    };
    let h = harness(snap.clone(), |app| app.set_tab(Tab::Settings));
    assert!(
        h.query_by_label_contains("someone has your 24 words")
            .is_some()
    );

    // Ready on this phone: nothing to register.
    snap.guardian.status = GuardianStatus::Ready {
        generation: 2,
        signatures_left: 1_000,
    };
    let h = harness(snap, |app| app.set_tab(Tab::Settings));
    assert!(h.query_by_label("Register a fresh guardian key").is_none());
}
