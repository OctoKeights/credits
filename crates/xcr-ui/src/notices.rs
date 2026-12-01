//! Licences of the assets `xcr-ui` embeds that aren't Rust crates: the fonts. Apps list these
//! next to their crate licences (Settings → Open-source licences).

/// A font or icon set compiled into the apps by `xcr-ui`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BundledAsset {
    /// Shown name, without spaces (the mobile notice format splits on the first space).
    pub name: &'static str,
    pub version: &'static str,
    /// SPDX licence identifier.
    pub licence: &'static str,
    /// The licence text with its copyright line, as the licence asks to be reproduced.
    pub notice: &'static str,
}

/// Every non-crate asset `xcr-ui` embeds.
pub const BUNDLED_ASSETS: &[BundledAsset] = &[
    BundledAsset {
        name: "Inter",
        version: "4.1",
        licence: "OFL-1.1",
        notice: include_str!("../assets/fonts/Inter-OFL.txt"),
    },
    BundledAsset {
        name: "JetBrains-Mono",
        version: "2.304",
        licence: "OFL-1.1",
        notice: include_str!("../assets/fonts/JetBrainsMono-OFL.txt"),
    },
    BundledAsset {
        name: "Phosphor-Icons",
        version: "2.1.0",
        licence: "MIT",
        notice: include_str!("../assets/icons/Phosphor-LICENSE.txt"),
    },
];
