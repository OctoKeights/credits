//! The component gallery (`xcr_ui::gallery`) in phone and desktop density, light and dark.
//!
//! `every_component_draws` runs on every `cargo test`: it drives the whole gallery through the
//! test harness (no GPU needed) and checks the accessible names the components give.
//!
//! `gallery_snapshots` renders the PNGs in `tests/snapshots/` with wgpu. Pixels differ a little
//! between GPUs and drivers, so it's opt-in rather than part of CI:
//!
//! ```text
//! cargo test -p xcr-ui --test gallery -- --ignored                     # compare
//! UPDATE_SNAPSHOTS=1 cargo test -p xcr-ui --test gallery -- --ignored  # refresh the PNGs
//! ```

use egui::Vec2;
use egui_kittest::Harness;
use egui_kittest::kittest::Queryable;
use xcr_ui::gallery::{self, GalleryState, Part};
use xcr_ui::{Density, Palette, Theme};

#[derive(Default)]
struct Page {
    ready: bool,
    gallery: GalleryState,
}

fn harness(density: Density, dark: bool, part: Part, render: bool) -> Harness<'static, Page> {
    let theme = Theme::new(Palette::for_mode(dark), density).with_reduce_motion(true);
    let (width, ppp) = match density {
        Density::Phone => (390.0, 1.5),
        Density::Desktop => (1180.0, 1.0),
    };
    let mut builder = Harness::builder()
        .with_size(Vec2::new(width, 4000.0))
        .with_pixels_per_point(ppp)
        .with_max_steps(8);
    if render {
        builder = builder.wgpu();
    }
    let mut h = builder.build_ui_state(
        move |ui, page: &mut Page| {
            // The first frame installs the fonts and visuals; egui uses them from the next.
            if !page.ready {
                xcr_ui::install_fonts(ui.ctx());
                ui.ctx().set_visuals(theme.visuals());
                ui.ctx().request_repaint();
                page.ready = true;
                return;
            }
            gallery::show_part(ui, &theme, &mut page.gallery, part);
        },
        Page::default(),
    );
    h.run();
    h.fit_contents();
    h
}

const CASES: [(Density, bool, Part, &str); 6] = [
    (Density::Phone, false, Part::First, "gallery_phone_light_1"),
    (Density::Phone, false, Part::Second, "gallery_phone_light_2"),
    (Density::Phone, true, Part::First, "gallery_phone_dark_1"),
    (Density::Phone, true, Part::Second, "gallery_phone_dark_2"),
    (Density::Desktop, false, Part::All, "gallery_desktop_light"),
    (Density::Desktop, true, Part::All, "gallery_desktop_dark"),
];

#[test]
fn every_component_draws() {
    for (density, dark) in [
        (Density::Phone, false),
        (Density::Phone, true),
        (Density::Desktop, false),
        (Density::Desktop, true),
    ] {
        let name = format!("{density:?} dark={dark}");
        let h = harness(density, dark, Part::All, false);
        // A few accessible names, one per kind of component.
        for label in [
            "Send",
            "Receive",
            "Enter an amount",
            "Remove contact",
            "Week",
            "Pending",
            "Review",
            "See all",
            "Hold to send",
            "Receive XCR",
            "Undo",
            "Share",
        ] {
            assert!(
                h.query_all_by_label(label).next().is_some(),
                "{name}: nothing labelled {label:?}"
            );
        }
    }
}

#[test]
#[ignore = "renders with wgpu; run with --ignored (UPDATE_SNAPSHOTS=1 to refresh)"]
fn gallery_snapshots() {
    let mut errors = Vec::new();
    for (density, dark, part, name) in CASES {
        let mut h = harness(density, dark, part, true);
        if let Err(e) = h.try_snapshot(name) {
            errors.push(e.to_string());
        }
    }
    assert!(errors.is_empty(), "{errors:#?}");
}
