//! Renders `assets/brand/*.svg` to PNG. Run from `assets/brand/render`:
//!
//! ```text
//! cargo run --release
//! ```
//!
//! Output goes to `assets/brand/png/`. The full mark is used from 64 px up; below that the
//! simplified `credits-mark-small.svg`, which stays sharp at favicon and ticker sizes.

use std::path::Path;

use resvg::{tiny_skia, usvg};

/// (source SVG, output name, sizes in px)
const JOBS: &[(&str, &str, &[u32])] = &[
    ("credits-mark-small.svg", "credits", &[16, 24, 32, 48]),
    (
        "credits-mark.svg",
        "credits",
        &[64, 96, 128, 200, 256, 512, 1024],
    ),
    ("credit-symbol.svg", "symbol", &[16, 32, 64, 256]),
    ("app-icon-ios.svg", "app-icon-ios", &[1024]),
    ("github-avatar.svg", "github-avatar", &[1024]),
    (
        "github-social-preview.svg",
        "github-social-preview",
        &[1280],
    ),
    (
        "app-icon-android-foreground.svg",
        "app-icon-android-foreground",
        &[432],
    ),
];

fn main() {
    let brand = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let out = brand.join("png");
    std::fs::create_dir_all(&out).expect("create png/");
    let opt = usvg::Options::default();
    for (src, name, sizes) in JOBS {
        let data = std::fs::read(brand.join(src)).unwrap_or_else(|e| panic!("{src}: {e}"));
        let tree = usvg::Tree::from_data(&data, &opt).unwrap_or_else(|e| panic!("{src}: {e}"));
        for &px in *sizes {
            // Sizes are widths; the height follows the SVG's aspect ratio.
            let height = (px as f32 * tree.size().height() / tree.size().width()).round() as u32;
            let mut pixmap = tiny_skia::Pixmap::new(px, height).expect("pixmap");
            let scale = px as f32 / tree.size().width();
            resvg::render(
                &tree,
                tiny_skia::Transform::from_scale(scale, scale),
                &mut pixmap.as_mut(),
            );
            // The logo exports have a transparent background: no edge pixel may be more than
            // faint anti-aliasing, or part of the shield has been cut off by the frame.
            if *name == "credits" || *name == "symbol" {
                let w = px as usize;
                let alpha = |x: usize, y: usize| pixmap.data()[(y * w + x) * 4 + 3];
                const FAINT: u8 = 64;
                let touching = (0..w).any(|i| {
                    alpha(i, 0) > FAINT
                        || alpha(i, w - 1) > FAINT
                        || alpha(0, i) > FAINT
                        || alpha(w - 1, i) > FAINT
                });
                assert!(
                    !touching,
                    "{src} at {px} px touches the edge: the frame crops it"
                );
            }
            let file = out.join(format!("{name}-{px}.png"));
            pixmap.save_png(&file).expect("write png");
            println!("{}", file.display());
        }
    }
}
