//! The Together screen: polls only where the network's rules allow them, and nothing that
//! signs happens without the review sheet.

use egui_kittest::Harness;
use egui_kittest::kittest::Queryable;
use xcr_cli::community::POLLS_CHANGE_NO_RULE;
use xcr_mobile::Insets;
use xcr_mobile::core::demo::demo_snapshot;
use xcr_mobile::core::{Appearance, Controller, Snapshot};
use xcr_mobile::ui::{MobileApp, TogetherSection};

/// The notice shows as a banner: its first sentence is the title, the rest the message.
fn notice() -> &'static str {
    POLLS_CHANGE_NO_RULE
        .split_inclusive(". ")
        .next()
        .unwrap()
        .trim_end()
}

fn harness(snap: Snapshot, section: TogetherSection) -> Harness<'static, MobileApp> {
    let ctx = egui::Context::default();
    let mut app = MobileApp::new(&ctx, Controller::offline(snap));
    app.open_together(section);
    let mut h = Harness::builder()
        .with_size(egui::vec2(393.0, 2000.0))
        .build_state(
            |ctx, app: &mut MobileApp| app.ui(ctx, Insets::default(), false),
            app,
        );
    h.run();
    h
}

#[test]
fn polls_show_only_where_the_rules_allow_them() {
    let mut snap = demo_snapshot(Appearance::Light);
    let h = harness(snap.clone(), TogetherSection::Polls);
    assert!(h.query_all_by_label(notice()).next().is_some());
    assert!(h.query_by_label("How upgrades really happen").is_some());

    // As on mainnet: no Polls section at all, even when asked for it.
    snap.together.polls_allowed = false;
    snap.together.polls.clear();
    let h = harness(snap, TogetherSection::Polls);
    assert!(h.query_all_by_label(notice()).next().is_none());
    assert!(h.query_by_label("Keep the hall open on Sundays?").is_none());
}

#[test]
fn voting_opens_the_review_with_the_no_rule_notice() {
    let h = harness(demo_snapshot(Appearance::Light), TogetherSection::Polls);
    h.get_by_label("Yes").click();
    let mut h = h;
    h.run();
    assert!(h.query_by_label("Your vote").is_some(), "no review sheet");
    assert!(h.query_all_by_label(notice()).count() >= 2);
}

#[test]
fn back_this_fills_in_the_pledge_to_back() {
    let mut h = harness(demo_snapshot(Appearance::Light), TogetherSection::Pledges);
    h.get_by_label("Back this").click();
    h.run();
    // The ID is filled in, so the form names the pledge it will back.
    let title = "New roof for the community hall";
    assert_eq!(h.query_all_by_label(title).count(), 2);
}
