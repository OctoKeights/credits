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
    ("app-icon-ios.svg", "app-icon-ios", &[1024]),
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
            let mut pixmap = tiny_skia::Pixmap::new(px, px).expect("pixmap");
            let scale = px as f32 / tree.size().width();
            resvg::render(
                &tree,
                tiny_skia::Transform::from_scale(scale, scale),
                &mut pixmap.as_mut(),
            );
            let file = out.join(format!("{name}-{px}.png"));
            pixmap.save_png(&file).expect("write png");
            println!("{}", file.display());
        }
    }
}
