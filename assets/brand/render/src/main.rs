// ============================================================================================== //
//                          ..::-----::..                                                         //
//                    ..::--=============--::..                     CREDITS (XCR)                 //
//              ..::--=========================--::..               ----------------------------- //
//        ..::--=====================================--::..         PEOPLE * PROGRESS * SECURITY  //
//  ..::--==================-------------==================--::..                                 //
// :==================-------------------------==================:  INTEGRITY                     //
// :==============---------------------------------==============:  INNOVATION                    //
// :==========-----------------------------------------==========:  OPPORTUNITY FOR ALL           //
// :=========--------###---------------------###--------=========:                                //
// :=========-------#####-------------------#####-------=========:  SPDX-License-Identifier:      //
// :=========--------#####-----------------#####--------=========:  Apache-2.0                    //
// :=================#####=================#####=================:  Copyright (c) 2026 Credits    //
// :---------======###############################======---------:                                //
// :---------======###############################======---------:  ----------------------------- //
// :---------=======+++++#####+++++++++#####+++++=======---------:  nllv jpap lqxn dwdn uhlr xbci //
// :---------=============#####=======#####=============---------:  rbcv sxal cupc inxn zczz wjjy //
//  :---------========#########################========---------:   zlpn jdzq tmkj ggpe rxjt bwoe //
//  :---------=========#######################=========---------:   lnlk qsyw sbyw jrpd verh sjhs //
//  :----------=============######+######=============----------:   xgdo xgfu                     //
//   :----------=============###########=============----------:    ----------------------------- //
//    :----------=============#########=============----------:                                   //
//     :-----------============#######============-----------:       VALORES * CONNEXIO * AUCTIO  //
//      :-----------============#####============-----------:                                     //
//        :-----------===========###===========-----------:                                       //
//         :------------==========#==========------------:                                        //
//           :-------------===============-------------:                                          //
//             ::---------------=====---------------::                                            //
//                ::-------------------------------::                                             //
//                   ::-------------------------::                                                //
//                       :::---------------:::                                                    //
//                            :::::::::::                                                         //
// ============================================================================================== //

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
            // The logo exports may run right up to their edges (the mark is full height), but
            // nothing may lie outside the frame, or the export cuts part of it off. Render again
            // onto a canvas one pixel larger on every side and check that border stays empty.
            if *name == "credits" || *name == "symbol" {
                let w = px as usize + 2;
                let mut padded = tiny_skia::Pixmap::new(px + 2, px + 2).expect("pixmap");
                resvg::render(
                    &tree,
                    tiny_skia::Transform::from_scale(scale, scale).post_translate(1.0, 1.0),
                    &mut padded.as_mut(),
                );
                let alpha = |x: usize, y: usize| padded.data()[(y * w + x) * 4 + 3];
                let outside = (0..w).any(|i| {
                    alpha(i, 0) != 0
                        || alpha(i, w - 1) != 0
                        || alpha(0, i) != 0
                        || alpha(w - 1, i) != 0
                });
                assert!(
                    !outside,
                    "{src} at {px} px runs past its frame: the export crops it"
                );
            }
            let file = out.join(format!("{name}-{px}.png"));
            pixmap.save_png(&file).expect("write png");
            println!("{}", file.display());
        }
    }
}
