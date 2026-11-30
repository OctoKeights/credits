//! The embedded fonts: Credits Inter (Inter with tabular digits, three weights) for text and
//! JetBrains Mono for addresses. See `assets/fonts/README.md` for where they come from.

use std::sync::Arc;

use egui::{FontData, FontDefinitions, FontFamily};

use crate::typography::{FAMILY_MEDIUM, FAMILY_SEMIBOLD};

const INTER_REGULAR: &[u8] = include_bytes!("../assets/fonts/CreditsInter-Regular.ttf");
const INTER_MEDIUM: &[u8] = include_bytes!("../assets/fonts/CreditsInter-Medium.ttf");
const INTER_SEMIBOLD: &[u8] = include_bytes!("../assets/fonts/CreditsInter-SemiBold.ttf");
const JETBRAINS_MONO: &[u8] = include_bytes!("../assets/fonts/JetBrainsMono-Regular.ttf");

/// The Credits font set: every family [`crate::Weight::family`] names, plus monospace.
///
/// egui's own fonts stay behind ours as fallbacks, so the emoji and symbols older screens draw
/// (the `∀` mark, some arrows) still render instead of showing as empty boxes.
pub fn font_definitions() -> FontDefinitions {
    let mut fonts = FontDefinitions::default();
    let egui_prop = fonts.families[&FontFamily::Proportional].clone();
    let egui_mono = fonts.families[&FontFamily::Monospace].clone();

    for (key, bytes) in [
        ("credits-inter-regular", INTER_REGULAR),
        ("credits-inter-medium", INTER_MEDIUM),
        ("credits-inter-semibold", INTER_SEMIBOLD),
        ("jetbrains-mono", JETBRAINS_MONO),
    ] {
        fonts
            .font_data
            .insert(key.to_owned(), Arc::new(FontData::from_static(bytes)));
    }

    // Text: Inter first, then egui's Ubuntu and emoji fonts, then its monospace (Hack) for
    // symbols neither has.
    let text_family = |first: &str| {
        let mut v = vec![first.to_owned()];
        v.extend(egui_prop.iter().cloned());
        v.extend(
            egui_mono
                .iter()
                .filter(|f| !v.contains(f))
                .cloned()
                .collect::<Vec<_>>(),
        );
        v
    };
    fonts.families.insert(
        FontFamily::Proportional,
        text_family("credits-inter-regular"),
    );
    fonts.families.insert(
        FontFamily::Name(FAMILY_MEDIUM.into()),
        text_family("credits-inter-medium"),
    );
    fonts.families.insert(
        FontFamily::Name(FAMILY_SEMIBOLD.into()),
        text_family("credits-inter-semibold"),
    );

    let mut mono = vec!["jetbrains-mono".to_owned()];
    mono.extend(egui_mono);
    fonts.families.insert(FontFamily::Monospace, mono);

    fonts
}

/// Installs the Credits fonts. Call once at start-up.
pub fn install_fonts(ctx: &egui::Context) {
    ctx.set_fonts(font_definitions());
}
