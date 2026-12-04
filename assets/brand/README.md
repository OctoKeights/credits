<p align="center"><img src="doc-banner.jpg" alt="Credits (XCR) — shield mark over vertical ∀ cryptographic and mathematical streams" width="100%" /></p>

# Credits brand assets

The Credits logo is the **shield mark**. It is a two-layer shield carrying the Credits symbol, the Double-Bar V, in white, on a transparent background. The outer shield runs from `#1888b8` (top) to `#094d8e` (bottom); the inner shield runs the other way, from `#0b5eaa` (top) to `#2090c1` (bottom). The same artwork is the app icon, the favicon and the ticker icon that exchanges and wallets show next to XCR. The rules are in section 2 of the design guide, [`docs/DESIGN.md` in `xcr-org/xcr-ui`](https://github.com/xcr-org/xcr-ui/blob/main/docs/DESIGN.md).

| File | What it's for |
|---|---|
| `credits-mark.svg` | The mark. Use it from 64 px up. Full height and stretched 1.2025× sideways, so the shield fills the square like the circular coin icons beside it (a circle crop trims its shoulders). |
| `credits-mark-small.svg` | The mark for 48 px and below: the shield fills more of the canvas, so it stays clear as a favicon, tray icon or ticker icon. The symbol inside has exactly the proportions of the full mark. |
| `credit-symbol.svg` | The Double-Bar V on its own, for text and one-colour uses (it is the currency symbol, not the logo). Same geometry as in the mark. |
| `app-icon-ios.svg` | iPhone app icon: full-bleed and opaque, as the App Store requires. iOS rounds the corners. |
| `app-icon-android-foreground.svg` | Android adaptive-icon foreground (108 dp at 4×). The shield stays inside the 66 dp safe circle. Background layer: solid `#0d2634` (dark teal). |
| `github-avatar.svg` | The mark on the dark canvas (`#0b1220`), 1024 × 1024: the avatar of the xcr-org GitHub organisation. |
| `github-social-preview.svg` | The mark on the dark canvas, 1280 × 640: the repository's social preview, shown when a link to it is shared. |
| `png/` | PNG exports, made by `render/`. |
| `render/` | A small Rust tool (its own workspace, using `resvg`) that renders the SVGs above to `png/`. |
| `doc-banner.jpg` | The banner at the top of each document in this repository. |
| `logo-test.html` | A local test page that compares logo variants at different sizes, in light and dark themes. |

## PNG sizes

`png/credits-<size>.png`, square with a transparent background:

- **16, 24, 32, 48** from `credits-mark-small.svg`: favicons, tray icons and ticker icons in tables.
- **64, 96, 128, 200, 256, 512, 1024** from `credits-mark.svg`. 200 and 256 are the sizes coin directories and exchanges usually ask for in a listing application; 512 and 1024 are for press and high-density screens.
- `symbol-<size>.png` at 16, 32, 64 and 256: the symbol alone, in brand blue.
- `app-icon-ios-1024.png` and `app-icon-android-foreground-432.png` for the store builds.
- `github-avatar-1024.png` and `github-social-preview-1280.png` for GitHub. Neither can be set through the API: upload them in the organisation's and the repository's settings.

The other repositories keep copies of these files. Credits Desktop's window and taskbar icon is a copy of `png/credits-256.png` in [`xcr-org/xcr-ui`](https://github.com/xcr-org/xcr-ui) (`crates/xcr-ui/assets/credits-256.png`). The websites in [`xcr-org/xcr-web`](https://github.com/xcr-org/xcr-web) use `web/shared/logo.svg` (a copy of the small mark) as their header logo and favicon. The xcr-credits.org brand page offers the mark, the small mark, the symbol and a selection of the PNGs as downloads.

## Regenerating the PNGs

After changing an SVG:

```sh
cd assets/brand/render
cargo run --release
```

Then copy the changed files to the repositories that use them: `crates/xcr-ui/assets/` in `xcr-ui`, and `web/shared/logo.svg` and `logo-full.svg` in `xcr-web`. Finally, rebuild xcr-credits.org (see `web/org/README.md` in `xcr-web`), which copies the brand kit downloads.

## Using the mark

- Do not recolour, stretch, rotate, outline, crop or add effects to the mark.
- Leave clear space of at least a quarter of its width on every side.
- It works on white. On the dark canvas (`#0b1220`) the bottom of the outer shield is low in contrast (2.2:1), so its lower edge softens there.
- The trademark policy is [`TRADEMARK.md`](../../TRADEMARK.md).
