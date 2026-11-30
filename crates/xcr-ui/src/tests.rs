use super::*;
use egui::Color32;

/// WCAG relative luminance.
fn lum(c: Color32) -> f64 {
    let ch = |v: u8| {
        let s = f64::from(v) / 255.0;
        if s <= 0.039_28 {
            s / 12.92
        } else {
            ((s + 0.055) / 1.055).powf(2.4)
        }
    };
    0.2126 * ch(c.r()) + 0.7152 * ch(c.g()) + 0.0722 * ch(c.b())
}

fn contrast(a: Color32, b: Color32) -> f64 {
    let (x, y) = (lum(a), lum(b));
    (x.max(y) + 0.05) / (x.min(y) + 0.05)
}

fn mode(pal: &Palette) -> &'static str {
    if pal.is_dark { "dark" } else { "light" }
}

/// Text (4.5:1), large text and control outlines (3:1).
const AA_TEXT: f64 = 4.5;
const AA_LARGE: f64 = 3.0;

/// Every text / background pair `docs/DESIGN.md` §2 and §11 promise, in both themes.
#[test]
fn every_promised_pair_meets_its_contrast() {
    let mut failures = Vec::new();
    let mut check = |what: String, fg: Color32, bg: Color32, min: f64| {
        let c = contrast(fg, bg);
        if c < min {
            failures.push(format!("{what}: {c:.2}:1 (needs {min}:1)"));
        }
    };
    for pal in [Palette::light(), Palette::dark()] {
        let m = mode(&pal);
        let surfaces = [
            ("bg", pal.bg),
            ("surface", pal.surface),
            ("surface-raised", pal.surface_raised),
            ("surface-sunken", pal.surface_sunken),
        ];
        // Text tones and status colours, as text on every surface.
        for (name, fg) in [
            ("text", pal.text),
            ("text-muted", pal.text_muted),
            ("text-faint", pal.text_faint),
            ("primary", pal.primary),
            ("success", pal.success),
            ("warning", pal.warning),
            ("danger", pal.danger),
        ] {
            for (s, bg) in surfaces {
                check(format!("{m} {name} on {s}"), fg, bg, AA_TEXT);
            }
        }
        // Chips: each status colour on its own soft tint; text on a primary-soft tile.
        for tone in [Tone::Info, Tone::Success, Tone::Warning, Tone::Danger] {
            let (fg, soft) = pal.tone(tone);
            check(format!("{m} {tone:?} on its soft tint"), fg, soft, AA_TEXT);
            check(
                format!("{m} text on {tone:?} soft"),
                pal.text,
                soft,
                AA_TEXT,
            );
        }
        let (neutral, neutral_soft) = pal.tone(Tone::Neutral);
        check(format!("{m} neutral chip"), neutral, neutral_soft, AA_TEXT);
        // Filled buttons.
        check(
            format!("{m} on-primary on primary"),
            pal.on_primary,
            pal.primary,
            AA_TEXT,
        );
        check(
            format!("{m} on-primary on primary-hover"),
            pal.on_primary,
            pal.primary_hover,
            AA_TEXT,
        );
        // Control outlines and focus rings.
        for (s, bg) in surfaces {
            check(
                format!("{m} border-strong on {s}"),
                pal.border_strong,
                bg,
                AA_LARGE,
            );
            check(
                format!("{m} primary ring on {s}"),
                pal.primary,
                bg,
                AA_LARGE,
            );
        }
        // Earlier names used as white-text fills by pre-redesign screens.
        for (name, fill) in [
            ("btn", pal.btn),
            ("btn_green", pal.btn_green),
            ("btn_red", pal.btn_red),
        ] {
            check(
                format!("{m} white on {name}"),
                Color32::WHITE,
                fill,
                AA_TEXT,
            );
        }
    }
    // The one call to action on a gradient.
    check(
        "accent-yellow-text on accent-yellow".into(),
        ON_ACCENT_YELLOW,
        ACCENT_YELLOW,
        AA_TEXT,
    );
    // White on the balance card's dimmed gradient, at both ends and the middle.
    let (teal, blue) = gradient_stops(true);
    for t in [0.0, 0.5, 1.0] {
        check(
            format!("white on dimmed gradient at {t}"),
            ON_GRADIENT,
            lerp(teal, blue, t),
            AA_TEXT,
        );
    }
    assert!(failures.is_empty(), "{failures:#?}");
}

/// The ratios quoted in the doc's tables are what the tokens give.
#[test]
fn quoted_ratios_match_the_doc() {
    let (l, d) = (Palette::light(), Palette::dark());
    for (what, got, quoted) in [
        (
            "light primary with white",
            contrast(Color32::WHITE, l.primary),
            5.1,
        ),
        (
            "dark primary on surface",
            contrast(d.primary, d.surface),
            6.1,
        ),
        (
            "light text-muted on surface",
            contrast(l.text_muted, l.surface),
            5.8,
        ),
        (
            "dark text-muted on surface",
            contrast(d.text_muted, d.surface),
            7.2,
        ),
    ] {
        assert!(
            (got - quoted).abs() < 0.15,
            "{what}: {got:.2}:1, doc says {quoted}:1"
        );
    }
}

#[test]
fn spacing_is_on_the_four_point_grid() {
    for s in space::SCALE {
        assert_eq!(s % 4.0, 0.0, "{s}");
    }
    assert!(space::SCALE.windows(2).all(|w| w[0] < w[1]));
}

#[test]
fn density_meets_target_sizes() {
    assert!(Density::Phone.min_target() >= 48.0);
    assert!(Density::Phone.button_height() >= 48.0);
    assert!(Density::Desktop.min_target() >= 32.0);
    for d in [Density::Phone, Density::Desktop] {
        assert!((36.0..=48.0).contains(&d.button_height()));
    }
}

#[test]
fn type_scale_lines_fit_their_text() {
    for role in TextRole::ALL {
        assert!(role.line_height() >= role.size(), "{role:?}");
    }
}

#[test]
fn addresses_split_into_groups_of_four() {
    let (prefix, chunks) = address_chunks("xcr1_abcdefghij");
    assert_eq!(prefix, "xcr1_");
    assert_eq!(chunks, ["abcd", "efgh", "ij"]);
    assert_eq!(address_chunks("").1.len(), 0);
}
